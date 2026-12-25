use std::sync::atomic::{AtomicUsize, Ordering};

use pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rcgen::crypto::{CryptoProvider, HashAlgorithm, HashOutput};
use rcgen::{
	BasicConstraints, CertificateParams, CertificateRevocationListParams, Error, Issuer,
	KeyIdMethod, KeyPairAlgorithm, PathLenConstraint, PublicKeyAlgorithm, PublicKeyData,
	RsaKeySize, SerialNumber, SignatureAlgorithm, SigningKey, ED25519, RSA_PKCS1_SHA256,
};

static GENERATIONS: AtomicUsize = AtomicUsize::new(0);
static RSA_GENERATIONS: AtomicUsize = AtomicUsize::new(0);
static LOADS: AtomicUsize = AtomicUsize::new(0);
static DIGESTS: AtomicUsize = AtomicUsize::new(0);
static VERIFICATIONS: AtomicUsize = AtomicUsize::new(0);

fn provider() -> &'static dyn CryptoProvider {
	&TEST_BACKEND
}

static TEST_BACKEND: TestBackend = TestBackend;

#[derive(Debug)]
struct TestBackend;

impl CryptoProvider for TestBackend {
	fn hash(&self, algorithm: HashAlgorithm, input: &[u8]) -> HashOutput {
		assert!(!input.is_empty());
		DIGESTS.fetch_add(1, Ordering::Relaxed);
		HashOutput::new(&vec![0x42; algorithm.output_len()])
	}

	fn generate(
		&self,
		algorithm: &'static KeyPairAlgorithm,
		key_size: Option<RsaKeySize>,
	) -> Result<(Box<dyn SigningKey + Send + Sync>, PrivateKeyDer<'static>), Error> {
		if let Some(key_size) = key_size {
			assert_eq!(key_size, RsaKeySize::_3072);
			RSA_GENERATIONS.fetch_add(1, Ordering::Relaxed);
			return Err(Error::KeyGenerationUnavailable);
		}
		GENERATIONS.fetch_add(1, Ordering::Relaxed);
		Ok((
			test_key_pair(algorithm),
			PrivateKeyDer::Pkcs8(vec![0x30, 0x00].into()),
		))
	}

	fn load_private_key(
		&self,
		_key_der: &PrivateKeyDer<'_>,
		algorithm: Option<&'static KeyPairAlgorithm>,
	) -> Result<Box<dyn SigningKey + Send + Sync>, Error> {
		LOADS.fetch_add(1, Ordering::Relaxed);
		Ok(test_key_pair(algorithm.unwrap_or(&ED25519)))
	}

	fn verify(
		&self,
		message: &[u8],
		signature: &[u8],
		public_key: &dyn PublicKeyData,
		algorithm: &'static SignatureAlgorithm,
	) -> Result<(), Error> {
		assert_eq!(public_key.key_algorithm(), ED25519.key_algorithm());
		assert_eq!(algorithm, ED25519.signature_algorithm());
		assert_eq!(public_key.der_bytes(), [7; 32]);
		assert!(!message.is_empty());
		assert_eq!(signature, [9; 64]);
		VERIFICATIONS.fetch_add(1, Ordering::Relaxed);
		Ok(())
	}
}

struct TestSigningKey {
	algorithm: &'static KeyPairAlgorithm,
	public_key: [u8; 32],
}

impl PublicKeyData for TestSigningKey {
	fn der_bytes(&self) -> &[u8] {
		&self.public_key
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		self.algorithm.key_algorithm()
	}
}

impl SigningKey for TestSigningKey {
	fn sign(&self, _msg: &[u8]) -> Result<Vec<u8>, Error> {
		Ok(vec![9; 64])
	}

	fn algorithm(&self) -> &'static SignatureAlgorithm {
		self.algorithm.signature_algorithm()
	}
}

fn test_key_pair(algorithm: &'static KeyPairAlgorithm) -> Box<dyn SigningKey + Send + Sync> {
	Box::new(TestSigningKey {
		algorithm,
		public_key: [7; 32],
	})
}

#[test]
fn explicit_provider_covers_all_rcgen_crypto() {
	let custom_provider = provider();
	let (key, _) = custom_provider.generate(&ED25519, None).unwrap();
	assert_eq!(GENERATIONS.load(Ordering::Relaxed), 1);
	assert_eq!(
		custom_provider
			.generate(&RSA_PKCS1_SHA256, Some(RsaKeySize::_3072))
			.unwrap_err(),
		Error::KeyGenerationUnavailable
	);
	assert_eq!(RSA_GENERATIONS.load(Ordering::Relaxed), 1);

	let mut params = CertificateParams::default();
	params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	let certificate = params.self_signed(&key, custom_provider).unwrap();
	assert!(!certificate.der().is_empty());
	assert!(DIGESTS.load(Ordering::Relaxed) >= 2); // default serial and subject key ID

	let issuer = Issuer::new(params, key);
	let crl = CertificateRevocationListParams::new(
		rcgen::date_time_ymd(2025, 1, 1),
		rcgen::date_time_ymd(2026, 1, 1),
		SerialNumber::from(1u64),
		KeyIdMethod::Sha384,
	)
	.signed_by(&issuer, custom_provider)
	.unwrap();
	assert!(!crl.der().is_empty());

	let fake_der = PrivatePkcs8KeyDer::from(vec![0x30, 0x00]);
	let loaded = custom_provider
		.load_private_key(&PrivateKeyDer::Pkcs8(fake_der.clone_key()), Some(&ED25519))
		.unwrap();
	assert_eq!(
		(loaded.key_algorithm(), loaded.algorithm()),
		(ED25519.key_algorithm(), ED25519.signature_algorithm())
	);
	assert_eq!(LOADS.load(Ordering::Relaxed), 1);

	#[cfg(feature = "x509-parser")]
	{
		let request = CertificateParams::default()
			.serialize_request(&loaded)
			.unwrap();
		let parsed =
			rcgen::CertificateSigningRequestParams::from_der(request.der(), custom_provider)
				.unwrap();
		assert_eq!(parsed.public_key.key_algorithm(), ED25519.key_algorithm());
		assert_eq!(VERIFICATIONS.load(Ordering::Relaxed), 1);
	}
}
