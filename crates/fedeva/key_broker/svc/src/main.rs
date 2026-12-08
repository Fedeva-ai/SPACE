//! Fedeva's intermediate-key broker for SPACE (proto/credential/provider/v2).
//!
//! Every intermediate key it issues is 32 random bytes, returned wrapped with AES-256-GCM under
//! the broker's root key. The additional data binds each wrap to the tenant (namespace and id)
//! and to the key id, so a blob only unwraps for the tenant it was issued to. A tenant whose id
//! is listed in the revocation file is answered ACCESS_REVOKED: SPACE's credential manager then
//! stops every wrap and unwrap for that organization once its cache expires, which makes the
//! organization's sandbox disks and snapshots unreadable wherever they are stored.
//!
//! The root key is the only secret that matters: without it no organization's data can be read
//! again, so it is kept outside the cluster as well. Authorization evidence is not supported, as
//! the contract requires, and any presented evidence is rejected in-band.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use clap::Parser;
use pplx_space_credential_provider_client::v2::intermediate_key_broker_server::{
    IntermediateKeyBroker, IntermediateKeyBrokerServer,
};
use pplx_space_credential_provider_client::v2::issue_intermediate_key_response::Outcome as IssueOutcome;
use pplx_space_credential_provider_client::v2::unwrap_intermediate_key_response::Outcome as UnwrapOutcome;
use pplx_space_credential_provider_client::v2::{
    AuthorizationEvidence, IntermediateKeyMaterial, IssueFailure, IssueFailureReason,
    IssueIntermediateKeyRequest, IssueIntermediateKeyResponse, TenantRef, UnwrapFailure,
    UnwrapFailureReason, UnwrapIntermediateKeyRequest, UnwrapIntermediateKeyResponse,
    WrappedIntermediateKey,
};
use subtle::ConstantTimeEq;
use tonic::transport::{Identity, ServerTlsConfig};
use tonic::{Request, Response, Status};
use zeroize::Zeroizing;

const WRAP_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const KEY_ID_PREFIX: &str = "fkb1-";
const AAD_DOMAIN: &[u8] = b"fedeva-space-key-broker/v1";

#[derive(Parser)]
#[command(
    name = "fedeva-space-key-broker-svc",
    version,
    disable_version_flag = true
)]
struct Cli {
    #[arg(short = 'v', long = "version", action = clap::ArgAction::Version)]
    _version: (),
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: SocketAddr,
    /// TLS certificate (PEM) the broker presents.
    #[arg(long)]
    tls_cert: PathBuf,
    /// TLS private key (PEM).
    #[arg(long)]
    tls_key: PathBuf,
    /// File holding the bearer token callers present.
    #[arg(long)]
    token_file: PathBuf,
    /// File holding the root key as 64 hexadecimal characters.
    #[arg(long)]
    root_key_file: PathBuf,
    /// Revoked tenants, one tenant id per line (`#` starts a comment). Read on every request.
    #[arg(long)]
    revoked_file: Option<PathBuf>,
    /// Upper bound on how long the caller may cache an unwrapped key: the revocation deadline.
    #[arg(long, default_value_t = 300)]
    max_cache_ttl_secs: u32,
}

struct Broker {
    cipher: Aes256Gcm,
    authorization: Zeroizing<Vec<u8>>,
    revoked_file: Option<PathBuf>,
    max_cache_ttl: Duration,
}

fn parse_root_key(text: &str) -> anyhow::Result<Zeroizing<[u8; KEY_LEN]>> {
    let text = text.trim();
    anyhow::ensure!(
        text.len() == KEY_LEN * 2,
        "root key must be {} hex characters",
        KEY_LEN * 2
    );
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    for (slot, pair) in key.iter_mut().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair)?;
        *slot = u8::from_str_radix(pair, 16)?;
    }
    Ok(key)
}

/// Length-prefixed, so no two different (namespace, id, key id) triples share an encoding.
fn additional_data(tenant: &TenantRef, key_id: &str) -> Vec<u8> {
    let mut out = AAD_DOMAIN.to_vec();
    for part in [
        tenant.namespace.as_bytes(),
        tenant.id.as_bytes(),
        key_id.as_bytes(),
    ] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn valid_tenant(tenant: Option<&TenantRef>) -> Option<&TenantRef> {
    tenant.filter(|t| !t.namespace.is_empty() && !t.id.is_empty())
}

impl Broker {
    fn new(
        root: &[u8; KEY_LEN],
        token: &str,
        revoked_file: Option<PathBuf>,
        ttl: Duration,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            cipher: Aes256Gcm::new_from_slice(&root[..])
                .map_err(|_| anyhow::anyhow!("AES-256-GCM takes a 32-byte key"))?,
            authorization: Zeroizing::new(format!("Bearer {}", token.trim()).into_bytes()),
            revoked_file,
            max_cache_ttl: ttl,
        })
    }

    fn authorize<T>(&self, request: &Request<T>) -> Result<(), Status> {
        let presented = request
            .metadata()
            .get("authorization")
            .map(|value| value.as_bytes())
            .unwrap_or_default();
        if bool::from(presented.ct_eq(self.authorization.as_slice())) {
            Ok(())
        } else {
            Err(Status::unauthenticated("invalid bearer credential"))
        }
    }

    fn wrap(&self, tenant: &TenantRef, key_id: &str, key: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce[..]);
        let aad = additional_data(tenant, key_id);
        let sealed = self
            .cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: key,
                    aad: &aad,
                },
            )
            .ok()?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
        out.push(WRAP_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Some(out)
    }

    fn unwrap(&self, tenant: &TenantRef, key_id: &str, blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (&version, rest) = blob.split_first()?;
        if version != WRAP_VERSION || rest.len() != NONCE_LEN + KEY_LEN + TAG_LEN {
            return None;
        }
        let (nonce, sealed) = rest.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        let aad = additional_data(tenant, key_id);
        let key = self
            .cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .ok()
            .map(Zeroizing::new)?;
        (key.len() == KEY_LEN).then_some(key)
    }

    /// `Err` when the revocation list cannot be read: the caller answers UNAVAILABLE rather than
    /// guess, and SPACE does not serve a stale key past its cache deadline.
    async fn revoked(&self, tenant: &TenantRef) -> std::io::Result<bool> {
        let Some(path) = &self.revoked_file else {
            return Ok(false);
        };
        match tokio::fs::read_to_string(path).await {
            Ok(text) => Ok(is_listed(&text, &tenant.id)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
}

fn is_listed(text: &str, tenant_id: &str) -> bool {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .any(|line| line == tenant_id)
}

fn evidence_presented(evidence: Option<&AuthorizationEvidence>) -> bool {
    evidence.is_some()
}

fn issue_failure(reason: IssueFailureReason, detail: &str) -> IssueOutcome {
    IssueOutcome::Failure(IssueFailure {
        reason: reason as i32,
        detail: detail.to_owned(),
    })
}

fn unwrap_failure(reason: UnwrapFailureReason, detail: &str) -> UnwrapOutcome {
    UnwrapOutcome::Failure(UnwrapFailure {
        reason: reason as i32,
        detail: detail.to_owned(),
    })
}

#[tonic::async_trait]
impl IntermediateKeyBroker for Broker {
    async fn issue_intermediate_key(
        &self,
        request: Request<IssueIntermediateKeyRequest>,
    ) -> Result<Response<IssueIntermediateKeyResponse>, Status> {
        self.authorize(&request)?;
        let request = request.into_inner();
        let outcome = match valid_tenant(request.tenant.as_ref()) {
            None => issue_failure(
                IssueFailureReason::InvalidTenant,
                "tenant namespace and id are required",
            ),
            Some(_) if evidence_presented(request.authorization.as_ref()) => issue_failure(
                IssueFailureReason::AuthorizationRejected,
                "this broker supports no authorization evidence scheme",
            ),
            Some(tenant) => match self.revoked(tenant).await {
                Err(_) => issue_failure(
                    IssueFailureReason::Unavailable,
                    "revocation list unreadable",
                ),
                Ok(true) => {
                    issue_failure(IssueFailureReason::AccessRevoked, "tenant access revoked")
                }
                Ok(false) => {
                    let mut key = Zeroizing::new([0u8; KEY_LEN]);
                    rand::fill(&mut key[..]);
                    let key_id = format!("{KEY_ID_PREFIX}{}", uuid::Uuid::now_v7());
                    match self.wrap(tenant, &key_id, &key[..]) {
                        Some(wrapped_key) => {
                            tracing::info!(tenant = %tenant.id, %key_id, "issued intermediate key");
                            IssueOutcome::Key(WrappedIntermediateKey {
                                key_id,
                                wrapped_key,
                            })
                        }
                        None => issue_failure(IssueFailureReason::Unavailable, "wrap failed"),
                    }
                }
            },
        };
        Ok(Response::new(IssueIntermediateKeyResponse {
            outcome: Some(outcome),
        }))
    }

    async fn unwrap_intermediate_key(
        &self,
        request: Request<UnwrapIntermediateKeyRequest>,
    ) -> Result<Response<UnwrapIntermediateKeyResponse>, Status> {
        self.authorize(&request)?;
        let request = request.into_inner();
        let outcome = match valid_tenant(request.tenant.as_ref()) {
            None => unwrap_failure(
                UnwrapFailureReason::InvalidKey,
                "tenant namespace and id are required",
            ),
            Some(_) if evidence_presented(request.authorization.as_ref()) => unwrap_failure(
                UnwrapFailureReason::AuthorizationRejected,
                "this broker supports no authorization evidence scheme",
            ),
            Some(tenant) => match self.revoked(tenant).await {
                Err(_) => unwrap_failure(
                    UnwrapFailureReason::Unavailable,
                    "revocation list unreadable",
                ),
                Ok(true) => {
                    unwrap_failure(UnwrapFailureReason::AccessRevoked, "tenant access revoked")
                }
                Ok(false) => match self.unwrap(tenant, &request.key_id, &request.wrapped_key) {
                    Some(key) => UnwrapOutcome::Key(IntermediateKeyMaterial {
                        plaintext_key: key.to_vec(),
                        max_cache_ttl: Some(prost_types::Duration {
                            seconds: i64::try_from(self.max_cache_ttl.as_secs()).unwrap_or(0),
                            nanos: 0,
                        }),
                    }),
                    None => unwrap_failure(
                        UnwrapFailureReason::InvalidKey,
                        "key does not unwrap for this tenant",
                    ),
                },
            },
        };
        Ok(Response::new(UnwrapIntermediateKeyResponse {
            outcome: Some(outcome),
        }))
    }
}

fn read(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    std::fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _telemetry = pplx_space_service_host::init_service("fedeva-space-key-broker")?;
    let cli = Cli::parse();
    let root = parse_root_key(&read(&cli.root_key_file)?)?;
    let token = read(&cli.token_file)?;
    anyhow::ensure!(
        token.trim().len() >= 32,
        "token must be at least 32 characters"
    );
    let broker = Broker::new(
        &root,
        &token,
        cli.revoked_file,
        Duration::from_secs(u64::from(cli.max_cache_ttl_secs)),
    )?;
    let identity = Identity::from_pem(std::fs::read(&cli.tls_cert)?, std::fs::read(&cli.tls_key)?);
    tracing::info!(listen = %cli.listen, "intermediate-key broker listening");
    tonic::transport::Server::builder()
        .tls_config(ServerTlsConfig::new().identity(identity))?
        .add_service(IntermediateKeyBrokerServer::new(broker))
        .serve(cli.listen)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(id: &str) -> TenantRef {
        TenantRef {
            namespace: "urn:fedeva:space".to_owned(),
            id: id.to_owned(),
        }
    }

    fn broker_with(root: u8) -> Broker {
        match Broker::new(
            &[root; KEY_LEN],
            "t".repeat(40).as_str(),
            None,
            Duration::from_secs(300),
        ) {
            Ok(b) => b,
            Err(e) => panic!("{e}"),
        }
    }

    fn broker() -> Broker {
        broker_with(7)
    }

    #[test]
    fn a_wrapped_key_unwraps_only_for_its_tenant_and_key_id() {
        let b = broker();
        let key = [9u8; KEY_LEN];
        let blob = b.wrap(&tenant("a"), "fkb1-x", &key).unwrap_or_default();
        assert_eq!(
            b.unwrap(&tenant("a"), "fkb1-x", &blob).map(|k| k.to_vec()),
            Some(key.to_vec())
        );
        assert!(b.unwrap(&tenant("b"), "fkb1-x", &blob).is_none());
        assert!(b.unwrap(&tenant("a"), "fkb1-y", &blob).is_none());
        let other_ns = TenantRef {
            namespace: "urn:other".to_owned(),
            id: "a".to_owned(),
        };
        assert!(b.unwrap(&other_ns, "fkb1-x", &blob).is_none());
    }

    #[test]
    fn a_tampered_or_foreign_blob_does_not_unwrap() {
        let b = broker();
        let mut blob = b
            .wrap(&tenant("a"), "fkb1-x", &[1u8; KEY_LEN])
            .unwrap_or_default();
        if let Some(last) = blob.last_mut() {
            *last ^= 1;
        }
        assert!(b.unwrap(&tenant("a"), "fkb1-x", &blob).is_none());
        let other = broker_with(8);
        let blob = other
            .wrap(&tenant("a"), "fkb1-x", &[1u8; KEY_LEN])
            .unwrap_or_default();
        assert!(b.unwrap(&tenant("a"), "fkb1-x", &blob).is_none());
        assert!(b.unwrap(&tenant("a"), "fkb1-x", &[]).is_none());
    }

    #[test]
    fn the_aad_encoding_is_unambiguous() {
        let one = TenantRef {
            namespace: "ab".to_owned(),
            id: "c".to_owned(),
        };
        let two = TenantRef {
            namespace: "a".to_owned(),
            id: "bc".to_owned(),
        };
        assert_ne!(additional_data(&one, "k"), additional_data(&two, "k"));
    }

    #[test]
    fn the_revocation_list_matches_whole_ids_and_skips_comments() {
        let text = "# offboarded\n0b6f-1\n  0b6f-2  # demo\n";
        assert!(is_listed(text, "0b6f-1"));
        assert!(is_listed(text, "0b6f-2"));
        assert!(!is_listed(text, "0b6f"));
        assert!(!is_listed(text, "offboarded"));
    }

    #[test]
    fn the_root_key_is_64_hex_characters() {
        parse_root_key(&"ab".repeat(32)).unwrap();
        parse_root_key("abc").unwrap_err();
        parse_root_key(&"zz".repeat(32)).unwrap_err();
    }
}
