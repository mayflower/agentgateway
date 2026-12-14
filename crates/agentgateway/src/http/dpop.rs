//! RFC 9449 proofs. A policy and its token cache share a process-local signing key.
use std::sync::{Arc, OnceLock};

use anyhow::{Context, ensure};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD as B64;
use http::{HeaderValue, Uri};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::crypto::digest::sha256;
use crate::http::Request;

#[derive(Clone)]
pub(crate) struct Dpop {
	key: Arc<OnceLock<SigningKey>>,
	nonces: Arc<quick_cache::sync::Cache<NonceScope, String>>,
}

#[derive(Clone, Hash, PartialEq, Eq)]
enum NonceScope {
	TokenEndpoint(String),
	ResourceOrigin(String),
}

impl Default for Dpop {
	fn default() -> Self {
		Self {
			key: Default::default(),
			nonces: Arc::new(quick_cache::sync::Cache::new(64)),
		}
	}
}

pub(crate) fn deserialize<'de, D: serde::Deserializer<'de>>(
	d: D,
) -> Result<Option<Dpop>, D::Error> {
	Ok(bool::deserialize(d)?.then(Dpop::default))
}

pub(crate) fn serialize<S: serde::Serializer>(
	value: &Option<Dpop>,
	s: S,
) -> Result<S::Ok, S::Error> {
	s.serialize_bool(value.is_some())
}

impl std::fmt::Debug for Dpop {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("Dpop")
	}
}

struct SigningKey {
	pair: EcdsaKeyPair,
	jwk: PublicKey,
}

#[derive(Serialize, Deserialize)]
struct PublicKey {
	crv: String,
	kty: String,
	x: String,
	y: String,
}

impl PublicKey {
	fn thumbprint(&self) -> String {
		// RFC 7638 requires the four public EC members in lexicographic order.
		hash(&serde_json::to_string(self).expect("string fields serialize"))
	}
}

fn hash(value: &str) -> String {
	B64.encode(sha256(value.as_bytes()))
}

// RFC 9449 section 4.3 excludes query and fragment. Normalize scheme,
// host, default port, dot segments and percent-encoded unreserved bytes.
fn target(uri: &Uri) -> anyhow::Result<url::Url> {
	let scheme = uri.scheme_str().context("missing scheme")?;
	let authority = uri.authority().context("missing authority")?;
	ensure!(
		matches!(scheme, "https" | "http")
			&& !authority.as_str().contains('@')
			&& !uri.path().contains('\\'),
		"invalid HTTP target"
	);
	let mut path = String::new();
	let mut bytes = uri.path().bytes();
	while let Some(c) = bytes.next() {
		if c == b'%' {
			let pair = [
				bytes.next().context("short escape")?,
				bytes.next().context("short escape")?,
			];
			ensure!(pair.iter().all(u8::is_ascii_hexdigit), "invalid escape");
			let value = u8::from_str_radix(std::str::from_utf8(&pair)?, 16)?;
			if value.is_ascii_alphanumeric() || b"-._~".contains(&value) {
				path.push(value as char)
			} else {
				path.push_str(&format!("%{value:02X}"))
			}
		} else {
			path.push(c as char)
		}
	}
	Ok(url::Url::parse(&format!("{scheme}://{authority}{path}"))?)
}

impl Dpop {
	pub fn validate(&self) -> anyhow::Result<()> {
		self.key()?;
		Ok(())
	}

	fn key(&self) -> anyhow::Result<&SigningKey> {
		if let Some(key) = self.key.get() {
			return Ok(key);
		}
		let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
			.map_err(|_| anyhow::anyhow!("could not generate DPoP key"))?;
		let point = pair.public_key().as_ref();
		let jwk = PublicKey {
			crv: "P-256".into(),
			kty: "EC".into(),
			x: B64.encode(&point[1..33]),
			y: B64.encode(&point[33..]),
		};
		Ok(self.key.get_or_init(|| SigningKey { pair, jwk }))
	}

	pub fn thumbprint(&self) -> anyhow::Result<String> {
		Ok(self.key()?.jwk.thumbprint())
	}

	pub fn proof(
		&self,
		method: &str,
		uri: &str,
		access: Option<&str>,
		nonce: Option<&str>,
	) -> anyhow::Result<HeaderValue> {
		let key = self.key()?;
		let header = json!({"typ":"dpop+jwt","alg":"ES256","jwk":key.jwk});
		let mut claims = json!({"htm":method, "htu":uri, "iat":jsonwebtoken::get_current_timestamp(), "jti":uuid::Uuid::new_v4().to_string()});
		if let Some(token) = access {
			claims["ath"] = hash(token).into();
		}
		if let Some(value) = nonce {
			claims["nonce"] = value.into();
		}
		let input = format!(
			"{}.{}",
			B64.encode(header.to_string()),
			B64.encode(claims.to_string())
		);
		let signature = key
			.pair
			.sign(&SystemRandom::new(), input.as_bytes())
			.map_err(|_| anyhow::anyhow!("could not sign DPoP proof"))?;
		let mut proof = HeaderValue::try_from(format!("{input}.{}", B64.encode(signature.as_ref())))?;
		proof.set_sensitive(true);
		Ok(proof)
	}
}

// Token endpoint calls also carry a handle for redacting reflected proofs.
#[derive(Clone, Default)]
pub(crate) struct TokenProof(pub Arc<OnceLock<HeaderValue>>);

pub(crate) struct Attempt {
	config: Dpop,
	scope: NonceScope,
}

pub(crate) fn nonce(headers: &http::HeaderMap) -> Option<&str> {
	let mut values = headers.get_all("dpop-nonce").iter();
	let v = values.next()?.to_str().ok()?;
	(values.next().is_none()
		&& !v.is_empty()
		&& v.len() <= 4096
		&& v.bytes().all(|c| matches!(c,0x21|0x23..=0x5b|0x5d..=0x7e)))
	.then_some(v)
}

impl Attempt {
	pub fn observe(&self, headers: &mut http::HeaderMap) {
		if let Some(value) = nonce(headers) {
			self
				.config
				.nonces
				.insert(self.scope.clone(), value.to_owned());
		}
	}
}

// Only an explicit DPoP challenge permits repeating a resource call.
// Commas in quoted parameter values do not separate challenges.
pub(crate) fn resource_challenge(resp: &crate::http::Response) -> bool {
	if resp.status() != http::StatusCode::UNAUTHORIZED || nonce(resp.headers()).is_none() {
		return false;
	}
	resp
		.headers()
		.get_all(http::header::WWW_AUTHENTICATE)
		.iter()
		.filter_map(|v| v.to_str().ok())
		.any(|line| {
			let (mut quoted, mut escaped, mut dpop) = (false, false, false);
			for part in line.split(|c| {
				if escaped {
					escaped = false;
				} else if quoted && c == '\\' {
					escaped = true;
				} else if c == '"' {
					quoted = !quoted;
				}
				c == ',' && !quoted
			}) {
				let part = part.trim();
				let mut param = part;
				if let Some((scheme, rest)) = part.split_once(char::is_whitespace)
					&& !rest.trim_start().starts_with('=')
					&& !scheme.contains('=')
				{
					dpop = scheme.eq_ignore_ascii_case("DPoP");
					param = rest.trim_start();
				} else if !part.contains('=') {
					dpop = false;
				}
				if dpop
					&& let Some((name, value)) = param.split_once('=')
					&& name.trim().eq_ignore_ascii_case("error")
					&& matches!(value.trim(), "use_dpop_nonce" | r#""use_dpop_nonce""#)
				{
					return true;
				}
			}
			false
		})
}

// Called after the transport has finalized the scheme and authority.
pub(crate) fn sign_backend(req: &mut Request) -> anyhow::Result<Option<Attempt>> {
	let Some(config) = req.extensions_mut().remove::<Dpop>() else {
		return Ok(None);
	};
	let token = req.extensions_mut().remove::<TokenProof>();
	let access = if token.is_some() {
		None
	} else {
		Some(authorization(req).context("missing DPoP access token")?)
	};
	let uri = target(req.uri())?;
	let scope = if token.is_some() {
		NonceScope::TokenEndpoint(uri.to_string())
	} else {
		NonceScope::ResourceOrigin(uri.origin().ascii_serialization())
	};
	let nonce = config.nonces.get(&scope);
	let proof = config.proof(
		req.method().as_str(),
		uri.as_str(),
		access,
		nonce.as_deref(),
	)?;
	if let Some(handle) = &token {
		let _ = handle.0.set(proof.clone());
	}
	req.headers_mut().insert("dpop", proof);
	Ok(Some(Attempt { config, scope }))
}

#[derive(Deserialize)]
struct ProofHeader {
	typ: String,
	alg: String,
	jwk: ProofKey,
	#[serde(flatten)]
	extra: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct ProofKey {
	crv: String,
	kty: String,
	x: String,
	y: String,
	#[serde(flatten)]
	extra: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct ProofClaims {
	jti: String,
	htm: String,
	htu: String,
	ath: String,
	iat: f64,
}

// Repeated validation by route JWT and MCP policies on the same request is
// legitimate. A separate inbound request cannot supply this extension.
#[derive(Clone, PartialEq)]
struct VerifiedProof([u8; 32]);

const MAX_AGE: u64 = 120;
const CLOCK_SKEW: u64 = 60;
const REPLAY_CAPACITY: usize = 100_000;

#[derive(Default)]
struct ReplayWindow {
	exhausted: bool,
	seen: std::collections::HashSet<[u8; 32]>,
	order: std::collections::VecDeque<(std::time::Instant, [u8; 32])>,
}

impl ReplayWindow {
	fn record(&mut self, id: [u8; 32], now: std::time::Instant, limit: usize) -> anyhow::Result<()> {
		while let Some((at, key)) = self.order.front() {
			if now.duration_since(*at).as_secs() <= MAX_AGE + CLOCK_SKEW {
				break;
			}
			self.seen.remove(key);
			self.order.pop_front();
		}
		// Never evict a still-valid proof to make room.
		if self.seen.len() >= limit {
			ensure!(!self.seen.contains(&id), "repeated DPoP proof");
			if !self.exhausted {
				tracing::warn!(capacity = limit, "DPoP replay window full");
				self.exhausted = true;
			}
			anyhow::bail!("DPoP replay window full");
		}
		self.exhausted = false;
		ensure!(self.seen.insert(id), "repeated DPoP proof");
		self.order.push_back((now, id));
		Ok(())
	}
}

pub(crate) fn authorization(req: &Request) -> Option<&str> {
	let (scheme, token) = req
		.headers()
		.get(http::header::AUTHORIZATION)?
		.to_str()
		.ok()?
		.split_once(' ')?;
	scheme
		.eq_ignore_ascii_case("DPoP")
		.then(|| token.trim_start_matches(' '))
}

pub(crate) fn verify(req: &mut Request, jkt: &str) -> anyhow::Result<()> {
	verify_at(req, jkt, jsonwebtoken::get_current_timestamp())
}

fn verify_at(req: &mut Request, jkt: &str, now: u64) -> anyhow::Result<()> {
	use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
	static REPLAY: std::sync::LazyLock<std::sync::Mutex<ReplayWindow>> =
		std::sync::LazyLock::new(Default::default);
	ensure!(
		req
			.headers()
			.get_all(http::header::AUTHORIZATION)
			.iter()
			.count()
			== 1,
		"ambiguous authorization"
	);
	let access = authorization(req).context("missing DPoP authorization")?;
	let mut headers = req.headers().get_all("dpop").iter();
	let proof = headers.next().context("missing proof")?.to_str()?;
	ensure!(
		headers.next().is_none() && proof.len() <= 8192,
		"invalid proof header"
	);
	let (input, sig) = proof.rsplit_once('.').context("missing signature")?;
	let (header, payload) = input.split_once('.').context("missing payload")?;
	let header: ProofHeader = serde_json::from_slice(&B64.decode(header)?)?;
	ensure!(
		header.typ.eq_ignore_ascii_case("dpop+jwt")
			&& header.alg == "ES256"
			&& !header.extra.contains_key("crit")
			&& !header.extra.contains_key("b64"),
		"unsupported proof header"
	);
	let jwk = header.jwk;
	ensure!(
		jwk.crv == "P-256" && jwk.kty == "EC" && !jwk.extra.contains_key("d"),
		"invalid proof key"
	);
	let key = PublicKey {
		crv: jwk.crv,
		kty: jwk.kty,
		x: jwk.x,
		y: jwk.y,
	};
	ensure!(key.thumbprint() == jkt, "wrong proof key");
	let x = B64.decode(key.x)?;
	let y = B64.decode(key.y)?;
	ensure!(x.len() == 32 && y.len() == 32, "invalid coordinates");
	let point = [&[4u8][..], &x, &y].concat();
	UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
		.verify(input.as_bytes(), &B64.decode(sig)?)
		.map_err(|_| anyhow::anyhow!("invalid proof signature"))?;
	let claims: ProofClaims = serde_json::from_slice(&B64.decode(payload)?)?;
	let now = now as f64;
	ensure!(
		(now - MAX_AGE as f64..=now + CLOCK_SKEW as f64).contains(&claims.iat)
			&& !claims.jti.is_empty()
			&& claims.jti.len() <= 256,
		"invalid proof time or id"
	);
	ensure!(
		claims.htm == req.method().as_str() && claims.ath == hash(access),
		"wrong method or token"
	);
	let original = crate::http::oauth::original_uri(req);
	ensure!(
		!claims.htu.contains(['?', '#']) && target(&claims.htu.parse()?)? == target(&original)?,
		"wrong proof URI"
	);
	let verified = VerifiedProof(sha256(proof.as_bytes()));
	if req.extensions().get::<VerifiedProof>() != Some(&verified) {
		let id = sha256(format!("{jkt}:{}", claims.jti).as_bytes());
		REPLAY
			.lock()
			.map_err(|_| anyhow::anyhow!("DPoP replay window unavailable"))?
			.record(id, std::time::Instant::now(), REPLAY_CAPACITY)?;
		req.extensions_mut().insert(verified);
	}
	Ok(())
}

#[test]
fn dpop_replay_capacity_is_reclaimed_only_after_expiry() {
	use std::time::{Duration, Instant};
	let mut window = ReplayWindow::default();
	let start = Instant::now();
	let end = start + Duration::from_secs(MAX_AGE + CLOCK_SKEW);
	window.record([1; 32], start, 2).unwrap();
	window
		.record([2; 32], start + Duration::from_secs(1), 2)
		.unwrap();
	assert_eq!(
		window.record([3; 32], end, 2).unwrap_err().to_string(),
		"DPoP replay window full"
	);
	assert!(window.exhausted);
	assert_eq!(
		window.record([1; 32], end, 2).unwrap_err().to_string(),
		"repeated DPoP proof"
	);
	let later = end + Duration::from_secs(1);
	window.record([3; 32], later, 2).unwrap();
	assert!(!window.exhausted);
	assert_eq!(window.order.len(), 2);
	assert!(!window.seen.contains(&[1; 32]));
	assert!(window.seen.contains(&[2; 32]));
	assert!(window.record([4; 32], later, 2).is_err());
}

#[test]
fn dpop_concurrent_requests_accept_one_proof_once() {
	let signer = Dpop::default();
	let key = signer.thumbprint().unwrap();
	let url = "https://gateway.example/mcp";
	let proof = signer.proof("GET", url, Some("access"), None).unwrap();
	let start = std::sync::Barrier::new(4);
	std::thread::scope(|scope| {
		let tasks: Vec<_> = (0..4)
			.map(|_| {
				scope.spawn(|| {
					let mut req = http::Request::builder()
						.uri(url)
						.header("authorization", "DPoP access")
						.header("dpop", proof.clone())
						.body(crate::http::Body::empty())
						.unwrap();
					start.wait();
					verify(&mut req, &key).is_ok()
				})
			})
			.collect();
		assert_eq!(
			tasks
				.into_iter()
				.map(|t| t.join().unwrap())
				.filter(|ok| *ok)
				.count(),
			1
		);
	});
}

#[test]
fn dpop_rfc9449_figure_13() {
	// Published interoperability vector, independent of the gateway signer.
	let proof = concat!(
		"eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieC",
		"I6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5Ijoi",
		"OVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6Il",
		"AtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1Ijo",
		"iaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0ZWRyZXNvdXJjZSIsImlhd",
		"CI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNFc05yV0JiMHhXWG9hTnk1OUl",
		"pS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1plemAgR6pxHF8",
		"y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA",
	);
	let mut req = http::Request::builder()
		.uri("https://resource.example.org/protectedresource")
		.header(
			"authorization",
			"DPoP Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU",
		)
		.header("dpop", proof)
		.body(crate::http::Body::empty())
		.unwrap();
	let jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
	let issued = 1562262618;
	assert!(verify_at(&mut req, jkt, issued + 121).is_err());
	assert!(verify_at(&mut req, jkt, issued - 61).is_err());
	verify_at(&mut req, jkt, issued).unwrap();
	verify_at(&mut req, jkt, issued).unwrap();
	assert!(verify_at(&mut req, "other", issued).is_err());
	*req.method_mut() = http::Method::POST;
	assert!(verify_at(&mut req, jkt, issued).is_err());
	*req.method_mut() = http::Method::GET;
	let original = std::mem::replace(
		req.uri_mut(),
		"https://resource.example.org/other".parse().unwrap(),
	);
	assert!(verify_at(&mut req, jkt, issued).is_err());
	*req.uri_mut() = original;
	let auth = req
		.headers_mut()
		.insert(
			"authorization",
			http::HeaderValue::from_static("DPoP other"),
		)
		.unwrap();
	assert!(verify_at(&mut req, jkt, issued).is_err());
	req.headers_mut().insert("authorization", auth);
	verify_at(&mut req, jkt, issued).unwrap();
	req
		.headers_mut()
		.insert("dpop", proof.replace(".2oW", ".3oW").parse().unwrap());
	assert!(verify_at(&mut req, jkt, issued).is_err());
}

#[test]
fn dpop_challenge_requires_an_explicit_resource_nonce() {
	for (value, expected) in [
		(r#"Bearer error="use_dpop_nonce""#, false),
		(
			r#"DPoP error="invalid_token", Bearer error="use_dpop_nonce""#,
			false,
		),
		(
			r#"DPoP error_description="retry, error=use_dpop_nonce, later""#,
			false,
		),
		(r#"Bearer realm="other", DPoP error="use_dpop_nonce""#, true),
		("dpop error = use_dpop_nonce", true),
	] {
		let resp = http::Response::builder()
			.status(401)
			.header("dpop-nonce", "nonce")
			.header("www-authenticate", value)
			.body(crate::http::Body::empty())
			.unwrap();
		assert_eq!(resource_challenge(&resp), expected, "{value}");
	}
}

#[test]
fn dpop_and_metadata_share_trusted_external_scheme() {
	use crate::http::oauth::{metadata_uri, original_uri, record_forwarded_scheme};
	use crate::transport::stream::TCPConnectionInfo;
	let config = Dpop::default();
	let key = config.thumbprint().unwrap();
	let url = "https://gateway.example/mcp";
	for (peer, proto, ok) in [
		("192.0.2.1:8000", "https", true),
		("198.51.100.1:8000", "https", false),
		("192.0.2.1:8000", "https,http", false),
	] {
		let mut req = http::Request::builder()
			.uri("http://gateway.example/mcp")
			.header("x-forwarded-proto", proto)
			.extension(TCPConnectionInfo {
				peer_addr: peer.parse().unwrap(),
				local_addr: "127.0.0.1:80".parse().unwrap(),
				start: std::time::Instant::now(),
				raw_peer_addr: None,
			})
			.header("authorization", "DPoP access")
			.header(
				"dpop",
				config.proof("GET", url, Some("access"), None).unwrap(),
			)
			.body(crate::http::Body::empty())
			.unwrap();
		record_forwarded_scheme(&mut req, &[]);
		if proto == "https" {
			assert_eq!(metadata_uri(&req), url);
			assert!(verify(&mut req, &key).is_err());
		}
		assert_eq!(original_uri(&req).scheme_str(), Some("http"));
		record_forwarded_scheme(&mut req, &["192.0.2.0/24".parse().unwrap()]);
		assert_eq!(metadata_uri(&req), original_uri(&req));
		assert_eq!(original_uri(&req) == url, ok);
		assert_eq!(verify(&mut req, &key).is_ok(), ok);
	}
}
