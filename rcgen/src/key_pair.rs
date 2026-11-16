#[cfg(feature = "crypto")]
use std::fmt;

#[cfg(feature = "aws_lc_rs")]
use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING};
#[cfg(feature = "pem")]
use pem::Pem;
#[cfg(any(feature = "crypto", feature = "pem"))]
use pki_types::PrivateKeyDer;
#[cfg(feature = "crypto")]
use pki_types::PrivatePkcs8KeyDer;
use yasna::{DERWriter, DERWriterSeq};

#[cfg(any(feature = "crypto", feature = "pem"))]
use crate::error::ExternalError;
#[cfg(all(feature = "crypto", feature = "aws_lc_rs"))]
use crate::ring_like::ecdsa_from_private_key_der;
#[cfg(all(feature = "crypto", feature = "aws_lc_rs"))]
use crate::ring_like::rsa::KeySize;
#[cfg(feature = "crypto")]
use crate::ring_like::{
	error as ring_error,
	rand::SystemRandom,
	signature::{
		self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as RingKeyPair, RsaEncoding, RsaKeyPair,
	},
	{ecdsa_from_pkcs8, rsa_key_pair_public_modulus_len},
};
#[cfg(feature = "crypto")]
use crate::sign_algo::{algo::*, KeyPairAlgorithm, SignAlgo};
use crate::sign_algo::{PublicKeyAlgorithm, SignatureAlgorithm};
use crate::Error;
#[cfg(feature = "pem")]
use crate::ENCODE_CONFIG;

/// A key pair variant
#[allow(clippy::large_enum_variant)]
#[cfg(feature = "crypto")]
pub(crate) enum KeyPairKind {
	/// A Ecdsa key pair
	Ec(EcdsaKeyPair),
	/// A Ed25519 key pair
	Ed(Ed25519KeyPair),
	/// A Pqdsa key pair
	#[cfg(feature = "aws_lc_rs")]
	Pq(PqdsaKeyPair),
	/// A RSA key pair
	Rsa(RsaKeyPair, &'static dyn RsaEncoding),
}

#[cfg(feature = "crypto")]
impl fmt::Debug for KeyPairKind {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::Ec(key_pair) => write!(f, "{key_pair:?}"),
			Self::Ed(key_pair) => write!(f, "{key_pair:?}"),
			#[cfg(feature = "aws_lc_rs")]
			Self::Pq(key_pair) => write!(f, "{key_pair:?}"),
			Self::Rsa(key_pair, _) => write!(f, "{key_pair:?}"),
		}
	}
}

/// The backend primitive implementing `alg`, or an error if the backend doesn't support it
#[cfg(feature = "crypto")]
fn signing_alg(alg: &KeyPairAlgorithm) -> Result<SignAlgo, Error> {
	static SUPPORTED: &[(&KeyPairAlgorithm, SignAlgo)] = &[
		(
			&RSA_PKCS1_SHA256,
			SignAlgo::Rsa(&signature::RSA_PKCS1_SHA256),
		),
		(
			&RSA_PKCS1_SHA384,
			SignAlgo::Rsa(&signature::RSA_PKCS1_SHA384),
		),
		(
			&RSA_PKCS1_SHA512,
			SignAlgo::Rsa(&signature::RSA_PKCS1_SHA512),
		),
		(
			&ECDSA_P256_SHA256,
			SignAlgo::EcDsa(&signature::ECDSA_P256_SHA256_ASN1_SIGNING),
		),
		(
			&ECDSA_P384_SHA384,
			SignAlgo::EcDsa(&signature::ECDSA_P384_SHA384_ASN1_SIGNING),
		),
		#[cfg(feature = "aws_lc_rs")]
		(
			&ECDSA_P521_SHA256,
			SignAlgo::EcDsa(&signature::ECDSA_P521_SHA256_ASN1_SIGNING),
		),
		#[cfg(feature = "aws_lc_rs")]
		(
			&ECDSA_P521_SHA384,
			SignAlgo::EcDsa(&signature::ECDSA_P521_SHA384_ASN1_SIGNING),
		),
		#[cfg(feature = "aws_lc_rs")]
		(
			&ECDSA_P521_SHA512,
			SignAlgo::EcDsa(&signature::ECDSA_P521_SHA512_ASN1_SIGNING),
		),
		(&ED25519, SignAlgo::EdDsa(&signature::ED25519)),
		#[cfg(feature = "aws_lc_rs")]
		(&ML_DSA_44, SignAlgo::PqDsa(&ML_DSA_44_SIGNING)),
		#[cfg(feature = "aws_lc_rs")]
		(&ML_DSA_65, SignAlgo::PqDsa(&ML_DSA_65_SIGNING)),
		#[cfg(feature = "aws_lc_rs")]
		(&ML_DSA_87, SignAlgo::PqDsa(&ML_DSA_87_SIGNING)),
	];

	SUPPORTED
		.iter()
		.find_map(|(supported, sign_alg)| (*supported == alg).then_some(*sign_alg))
		.ok_or(Error::KeyPairAlgorithmUnavailable)
}

/// A key pair used to sign certificates and CSRs
#[cfg(feature = "crypto")]
#[derive(Debug)]
pub struct KeyPair {
	pub(crate) kind: KeyPairKind,
	pub(crate) alg: &'static KeyPairAlgorithm,
}

#[cfg(feature = "crypto")]
impl KeyPair {
	/// Generate a new random [`ECDSA_P384_SHA384`] key pair
	#[cfg(feature = "crypto")]
	pub fn generate() -> Result<(Self, PrivateKeyDer<'static>), Error> {
		Self::generate_for(&ECDSA_P384_SHA384)
	}

	/// Generate a new random key pair for the specified key pair algorithm
	///
	/// Use [`Self::generate`] to generate a key pair with the default algorithm.
	/// If passed an RSA algorithm, it depends on the backend whether we return
	/// a generated key or an error for key generation being unavailable.
	/// Currently, only `aws-lc-rs` supports RSA key generation.
	#[cfg(feature = "crypto")]
	pub fn generate_for(
		alg: &'static KeyPairAlgorithm,
	) -> Result<(Self, PrivateKeyDer<'static>), Error> {
		let rng = &SystemRandom::new();

		match signing_alg(alg)? {
			SignAlgo::EcDsa(sign_alg) => {
				let key_pair_doc = EcdsaKeyPair::generate_pkcs8(sign_alg, rng)._err()?;
				Ok((
					KeyPair {
						kind: KeyPairKind::Ec(ecdsa_from_pkcs8(
							sign_alg,
							key_pair_doc.as_ref(),
							rng,
						)?),
						alg,
					},
					PrivateKeyDer::Pkcs8(key_pair_doc.as_ref().to_vec().into()),
				))
			},
			SignAlgo::EdDsa(_sign_alg) => {
				let key_pair_doc = Ed25519KeyPair::generate_pkcs8(rng)._err()?;
				Ok((
					KeyPair {
						kind: KeyPairKind::Ed(
							Ed25519KeyPair::from_pkcs8(key_pair_doc.as_ref())._err()?,
						),
						alg,
					},
					PrivateKeyDer::Pkcs8(key_pair_doc.as_ref().to_vec().into()),
				))
			},
			#[cfg(feature = "aws_lc_rs")]
			SignAlgo::PqDsa(sign_alg) => {
				let key_pair = PqdsaKeyPair::generate(sign_alg)._err()?;
				let der =
					PrivateKeyDer::Pkcs8(key_pair.to_pkcs8v1()._err()?.as_ref().to_vec().into());
				Ok((
					KeyPair {
						kind: KeyPairKind::Pq(key_pair),
						alg,
					},
					der,
				))
			},
			#[cfg(feature = "aws_lc_rs")]
			SignAlgo::Rsa(sign_alg) => Self::generate_rsa_inner(alg, sign_alg, KeySize::Rsa2048),
			// Ring doesn't have RSA key generation yet:
			// https://github.com/briansmith/ring/issues/219
			// https://github.com/briansmith/ring/pull/733
			#[cfg(all(feature = "ring", not(feature = "aws_lc_rs")))]
			SignAlgo::Rsa(_sign_alg) => Err(Error::KeyGenerationUnavailable),
		}
	}

	/// Generates a new random RSA key pair for the specified key size
	///
	/// If passed an algorithm that is not RSA, it will return
	/// [`Error::KeyGenerationUnavailable`].
	#[cfg(all(feature = "crypto", feature = "aws_lc_rs"))]
	pub fn generate_rsa_for(
		alg: &'static KeyPairAlgorithm,
		key_size: RsaKeySize,
	) -> Result<(Self, PrivateKeyDer<'static>), Error> {
		match signing_alg(alg)? {
			SignAlgo::Rsa(sign_alg) => {
				let key_size = match key_size {
					RsaKeySize::_2048 => KeySize::Rsa2048,
					RsaKeySize::_3072 => KeySize::Rsa3072,
					RsaKeySize::_4096 => KeySize::Rsa4096,
				};
				Self::generate_rsa_inner(alg, sign_alg, key_size)
			},
			_ => Err(Error::KeyGenerationUnavailable),
		}
	}

	#[cfg(all(feature = "crypto", feature = "aws_lc_rs"))]
	fn generate_rsa_inner(
		alg: &'static KeyPairAlgorithm,
		sign_alg: &'static dyn RsaEncoding,
		key_size: KeySize,
	) -> Result<(Self, PrivateKeyDer<'static>), Error> {
		use aws_lc_rs::encoding::AsDer;

		let key_pair = RsaKeyPair::generate(key_size)._err()?;
		let der = PrivateKeyDer::Pkcs8(key_pair.as_der()._err()?.as_ref().to_vec().into());

		Ok((
			KeyPair {
				kind: KeyPairKind::Rsa(key_pair, sign_alg),
				alg,
			},
			der,
		))
	}

	/// Parses a PEM-encoded private key and determines its key pair algorithm.
	///
	/// Both backends accept PKCS#8 "PRIVATE KEY" blocks. The `aws_lc_rs` backend
	/// recognizes ML-DSA keys in that format and also accepts PKCS#1 "RSA PRIVATE KEY"
	/// and SEC1 "EC PRIVATE KEY" blocks.
	#[cfg(all(feature = "pem", feature = "crypto"))]
	pub fn from_pem(pem_str: &str) -> Result<Self, Error> {
		let private_key = pem::parse(pem_str)._err()?;
		Self::try_from(private_key.contents())
	}

	/// Obtains a key pair from a PKCS#8 PEM block using the specified [`KeyPairAlgorithm`].
	///
	/// The PEM block is labeled "PRIVATE KEY". Its contents are parsed by
	/// [`Self::from_pkcs8_der_and_sign_algo`].
	#[cfg(all(feature = "pem", feature = "crypto"))]
	pub fn from_pkcs8_pem_and_sign_algo(
		pem_str: &str,
		alg: &'static KeyPairAlgorithm,
	) -> Result<Self, Error> {
		let private_key = pem::parse(pem_str)._err()?;
		let private_key_der: &[_] = private_key.contents();
		Self::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(private_key_der), alg)
	}

	/// Obtains the key pair from a DER formatted key using the specified [`KeyPairAlgorithm`]
	///
	/// The `aws_lc_rs` backend accepts ML-DSA-44, ML-DSA-65, and ML-DSA-87 keys.
	///
	/// If you have a [`PrivatePkcs8KeyDer`], you can usually rely on the [`TryFrom`] implementation
	/// to obtain a [`KeyPair`] -- it will determine the correct [`KeyPairAlgorithm`] for you.
	/// However, sometimes multiple key pair algorithms fit for the same DER key. In those instances,
	/// you can use this function to precisely specify the `KeyPairAlgorithm`.
	///
	/// [`rustls_pemfile::private_key()`] is often used to obtain a [`PrivateKeyDer`] from PEM
	/// input. If the obtained [`PrivateKeyDer`] is a `Pkcs8` variant, you can use its contents
	/// as input for this function. Alternatively, if you already have a byte slice containing DER,
	/// it can trivially be converted into [`PrivatePkcs8KeyDer`] using the [`Into`] trait.
	///
	/// [`rustls_pemfile::private_key()`]: https://docs.rs/rustls-pemfile/latest/rustls_pemfile/fn.private_key.html
	/// [`PrivateKeyDer`]: https://docs.rs/rustls-pki-types/latest/rustls_pki_types/enum.PrivateKeyDer.html
	#[cfg(feature = "crypto")]
	pub fn from_pkcs8_der_and_sign_algo(
		pkcs8: &PrivatePkcs8KeyDer<'_>,
		alg: &'static KeyPairAlgorithm,
	) -> Result<Self, Error> {
		let rng = &SystemRandom::new();
		let serialized_der = pkcs8.secret_pkcs8_der();

		let kind = match signing_alg(alg)? {
			SignAlgo::EdDsa(_) => {
				KeyPairKind::Ed(Ed25519KeyPair::from_pkcs8_maybe_unchecked(serialized_der)._err()?)
			},
			SignAlgo::EcDsa(sign_alg) => {
				KeyPairKind::Ec(ecdsa_from_pkcs8(sign_alg, serialized_der, rng)?)
			},
			SignAlgo::Rsa(sign_alg) => {
				KeyPairKind::Rsa(RsaKeyPair::from_pkcs8(serialized_der)._err()?, sign_alg)
			},
			#[cfg(feature = "aws_lc_rs")]
			SignAlgo::PqDsa(sign_alg) => {
				KeyPairKind::Pq(PqdsaKeyPair::from_pkcs8(sign_alg, serialized_der)._err()?)
			},
		};

		Ok(KeyPair { kind, alg })
	}

	/// Obtains the key pair from a PEM formatted key
	/// using the specified [`KeyPairAlgorithm`]
	///
	/// Both backends accept PKCS#8 "PRIVATE KEY" blocks. The `aws_lc_rs` backend
	/// supports ML-DSA keys in that format. It also accepts "RSA PRIVATE KEY" and
	/// "EC PRIVATE KEY" blocks. See [`Self::from_der_and_sign_algo`].
	#[cfg(all(feature = "pem", feature = "crypto"))]
	pub fn from_pem_and_sign_algo(
		pem_str: &str,
		alg: &'static KeyPairAlgorithm,
	) -> Result<Self, Error> {
		let private_key = pem::parse(pem_str)._err()?;
		let private_key: &[_] = private_key.contents();
		Self::from_der_and_sign_algo(
			&PrivateKeyDer::try_from(private_key).map_err(|_| Error::CouldNotParseKeyPair)?,
			alg,
		)
	}

	/// Obtains the key pair from a DER formatted key
	/// using the specified [`KeyPairAlgorithm`]
	///
	/// Both backends accept [`PrivateKeyDer::Pkcs8`]. The `aws_lc_rs` backend supports
	/// ML-DSA keys in that format. It also accepts PKCS#1 RSA keys and SEC1 EC keys.
	///
	/// If you have a [`PrivateKeyDer`], you can usually rely on the [`TryFrom`] implementation
	/// to obtain a [`KeyPair`] -- it will determine the correct [`KeyPairAlgorithm`] for you.
	/// However, sometimes multiple key pair algorithms fit for the same DER key. In those instances,
	/// you can use this function to precisely specify the `KeyPairAlgorithm`.
	///
	/// You can use [`rustls_pemfile::private_key`] to get the `key` input. If
	/// you have already a byte slice, just calling `try_into()` will convert it to a [`PrivateKeyDer`].
	///
	/// [`rustls_pemfile::private_key`]: https://docs.rs/rustls-pemfile/latest/rustls_pemfile/fn.private_key.html
	#[cfg(feature = "crypto")]
	pub fn from_der_and_sign_algo(
		key: &PrivateKeyDer<'_>,
		alg: &'static KeyPairAlgorithm,
	) -> Result<Self, Error> {
		#[cfg(all(feature = "ring", not(feature = "aws_lc_rs")))]
		{
			if let PrivateKeyDer::Pkcs8(key) = key {
				Self::from_pkcs8_der_and_sign_algo(key, alg)
			} else {
				Err(Error::CouldNotParseKeyPair)
			}
		}
		#[cfg(feature = "aws_lc_rs")]
		{
			let is_pkcs8 = matches!(key, PrivateKeyDer::Pkcs8(_));

			let rsa_key_pair_from = if is_pkcs8 {
				RsaKeyPair::from_pkcs8
			} else {
				RsaKeyPair::from_der
			};

			let serialized_der = key.secret_der().to_vec();

			let kind = match signing_alg(alg)? {
				SignAlgo::EdDsa(_) => KeyPairKind::Ed(
					Ed25519KeyPair::from_pkcs8_maybe_unchecked(&serialized_der)._err()?,
				),
				SignAlgo::EcDsa(sign_alg) => {
					KeyPairKind::Ec(ecdsa_from_private_key_der(sign_alg, &serialized_der)?)
				},
				SignAlgo::Rsa(sign_alg) => {
					KeyPairKind::Rsa(rsa_key_pair_from(&serialized_der)._err()?, sign_alg)
				},
				// ML-DSA keys only come in PKCS#8
				SignAlgo::PqDsa(sign_alg) if is_pkcs8 => {
					KeyPairKind::Pq(PqdsaKeyPair::from_pkcs8(sign_alg, &serialized_der)._err()?)
				},
				SignAlgo::PqDsa(_) => return Err(Error::CouldNotParseKeyPair),
			};

			Ok(KeyPair { kind, alg })
		}
	}

	/// Get the raw public key of this key pair
	///
	/// The key is in raw format, as how [`KeyPair::public_key()`][public_key]
	/// would output, and how [`UnparsedPublicKey::verify()`][verify]
	/// would accept.
	///
	/// [public_key]: crate::ring_like::signature::KeyPair::public_key()
	/// [verify]: crate::ring_like::signature::UnparsedPublicKey::verify()
	pub fn public_key_raw(&self) -> &[u8] {
		self.der_bytes()
	}

	/// Check if this key pair can be used with the given key pair algorithm
	pub fn is_compatible(&self, alg: &KeyPairAlgorithm) -> bool {
		self.alg == alg
	}

	/// Returns (possibly multiple) compatible [`KeyPairAlgorithm`]'s
	/// that the key can be used with
	pub fn compatible_algs(&self) -> impl Iterator<Item = &'static KeyPairAlgorithm> {
		std::iter::once(self.alg)
	}

	/// Return the key pair's public key in PEM format
	///
	/// The returned string can be interpreted with `openssl pkey --inform PEM -pubout -pubin -text`
	#[cfg(feature = "pem")]
	pub fn public_key_pem(&self) -> String {
		let contents = self.subject_public_key_info();
		let p = Pem::new("PUBLIC KEY", contents);
		pem::encode_config(&p, ENCODE_CONFIG)
	}
}

#[cfg(feature = "crypto")]
impl SigningKey for KeyPair {
	fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
		Ok(match &self.kind {
			KeyPairKind::Ec(kp) => {
				let system_random = SystemRandom::new();
				let signature = kp.sign(&system_random, msg)._err()?;
				signature.as_ref().to_owned()
			},
			KeyPairKind::Ed(kp) => kp.sign(msg).as_ref().to_owned(),
			#[cfg(feature = "aws_lc_rs")]
			KeyPairKind::Pq(kp) => {
				let mut signature = vec![0; kp.algorithm().signature_len()];
				kp.sign(msg, &mut signature)._err()?;
				signature
			},
			KeyPairKind::Rsa(kp, padding_alg) => {
				let system_random = SystemRandom::new();
				let mut signature = vec![0; rsa_key_pair_public_modulus_len(kp)];
				kp.sign(*padding_alg, &system_random, msg, &mut signature)
					._err()?;
				signature
			},
		})
	}

	fn algorithm(&self) -> &'static SignatureAlgorithm {
		self.alg.signature_algorithm()
	}
}

#[cfg(feature = "crypto")]
impl PublicKeyData for KeyPair {
	fn der_bytes(&self) -> &[u8] {
		match &self.kind {
			KeyPairKind::Ec(kp) => kp.public_key().as_ref(),
			KeyPairKind::Ed(kp) => kp.public_key().as_ref(),
			#[cfg(feature = "aws_lc_rs")]
			KeyPairKind::Pq(kp) => kp.public_key().as_ref(),
			KeyPairKind::Rsa(kp, _) => kp.public_key().as_ref(),
		}
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		self.alg.key_algorithm()
	}
}

#[cfg(feature = "crypto")]
impl TryFrom<&[u8]> for KeyPair {
	type Error = Error;

	fn try_from(key: &[u8]) -> Result<KeyPair, Error> {
		let key = &PrivateKeyDer::try_from(key).map_err(|_| Error::CouldNotParseKeyPair)?;

		key.try_into()
	}
}

#[cfg(feature = "crypto")]
impl TryFrom<Vec<u8>> for KeyPair {
	type Error = Error;

	fn try_from(key: Vec<u8>) -> Result<KeyPair, Error> {
		let key = &PrivateKeyDer::try_from(key).map_err(|_| Error::CouldNotParseKeyPair)?;

		key.try_into()
	}
}

#[cfg(feature = "crypto")]
impl TryFrom<&PrivatePkcs8KeyDer<'_>> for KeyPair {
	type Error = Error;

	fn try_from(key: &PrivatePkcs8KeyDer) -> Result<KeyPair, Error> {
		key.secret_pkcs8_der().try_into()
	}
}

#[cfg(feature = "crypto")]
impl TryFrom<&PrivateKeyDer<'_>> for KeyPair {
	type Error = Error;

	fn try_from(key: &PrivateKeyDer) -> Result<KeyPair, Error> {
		#[cfg(all(feature = "ring", not(feature = "aws_lc_rs")))]
		let (kind, alg) = {
			let PrivateKeyDer::Pkcs8(pkcs8) = key else {
				return Err(Error::CouldNotParseKeyPair);
			};
			let pkcs8 = pkcs8.secret_pkcs8_der();
			let rng = SystemRandom::new();
			let (kind, alg) = if let Ok(edkp) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8) {
				(KeyPairKind::Ed(edkp), &ED25519)
			} else if let Ok(eckp) =
				ecdsa_from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
			{
				(KeyPairKind::Ec(eckp), &ECDSA_P256_SHA256)
			} else if let Ok(eckp) =
				ecdsa_from_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8, &rng)
			{
				(KeyPairKind::Ec(eckp), &ECDSA_P384_SHA384)
			} else if let Ok(rsakp) = RsaKeyPair::from_pkcs8(pkcs8) {
				(
					KeyPairKind::Rsa(rsakp, &signature::RSA_PKCS1_SHA256),
					&RSA_PKCS1_SHA256,
				)
			} else {
				return Err(Error::CouldNotParseKeyPair);
			};

			(kind, alg)
		};
		#[cfg(feature = "aws_lc_rs")]
		let (kind, alg) = {
			let is_pkcs8 = matches!(key, PrivateKeyDer::Pkcs8(_));

			let der = key.secret_der();

			let rsa_key_pair_from = if is_pkcs8 {
				RsaKeyPair::from_pkcs8
			} else {
				RsaKeyPair::from_der
			};

			let (kind, alg) = if let Ok(edkp) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
				(KeyPairKind::Ed(edkp), &ED25519)
			} else if let Ok(eckp) =
				ecdsa_from_private_key_der(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der)
			{
				(KeyPairKind::Ec(eckp), &ECDSA_P256_SHA256)
			} else if let Ok(eckp) =
				ecdsa_from_private_key_der(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, der)
			{
				(KeyPairKind::Ec(eckp), &ECDSA_P384_SHA384)
			} else if let Ok(eckp) =
				ecdsa_from_private_key_der(&signature::ECDSA_P521_SHA512_ASN1_SIGNING, der)
			{
				(KeyPairKind::Ec(eckp), &ECDSA_P521_SHA512)
			} else if let Ok(rsakp) = rsa_key_pair_from(der) {
				(
					KeyPairKind::Rsa(rsakp, &signature::RSA_PKCS1_SHA256),
					&RSA_PKCS1_SHA256,
				)
			} else if let PrivateKeyDer::Pkcs8(pkcs8) = key {
				return [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87]
					.into_iter()
					.find_map(|alg| Self::from_pkcs8_der_and_sign_algo(pkcs8, alg).ok())
					.ok_or(Error::CouldNotParseKeyPair);
			} else {
				return Err(Error::CouldNotParseKeyPair);
			};
			(kind, alg)
		};

		Ok(KeyPair { kind, alg })
	}
}

/// The key size used for RSA key generation
#[cfg(all(feature = "crypto", feature = "aws_lc_rs"))]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RsaKeySize {
	/// 2048 bits
	_2048,
	/// 3072 bits
	_3072,
	/// 4096 bits
	_4096,
}

pub(crate) fn sign_der(
	key: &impl SigningKey,
	f: impl FnOnce(&mut DERWriterSeq<'_>) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
	if !key.algorithm().suits_key(key.key_algorithm()) {
		return Err(Error::SignatureAlgorithmMismatch);
	}

	yasna::try_construct_der(|writer| {
		writer.write_sequence(|writer| {
			let data = yasna::try_construct_der(|writer| writer.write_sequence(f))?;
			writer.next().write_der(&data);

			// Write signatureAlgorithm
			key.algorithm().write_alg_ident(writer.next());

			// Write signature
			let sig = key.sign(&data)?;
			let writer = writer.next();
			writer.write_bitvec_bytes(&sig, sig.len() * 8);

			Ok(())
		})
	})
}

impl<S: SigningKey + ?Sized> SigningKey for &S {
	fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
		(*self).sign(msg)
	}

	fn algorithm(&self) -> &'static SignatureAlgorithm {
		(*self).algorithm()
	}
}

/// A key that can be used to sign messages
pub trait SigningKey: PublicKeyData {
	/// Signs `msg` using the selected algorithm
	fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error>;

	/// The algorithm of the signatures this key produces
	///
	/// It must be usable with [`PublicKeyData::key_algorithm()`], e.g. an ECDSA signature
	/// algorithm for an ECDSA key. Otherwise, signing fails with
	/// [`Error::SignatureAlgorithmMismatch`].
	fn algorithm(&self) -> &'static SignatureAlgorithm;
}

#[cfg(feature = "crypto")]
impl<T> ExternalError<T> for Result<T, ring_error::KeyRejected> {
	fn _err(self) -> Result<T, Error> {
		self.map_err(|e| Error::RingKeyRejected(e.to_string()))
	}
}

#[cfg(feature = "crypto")]
impl<T> ExternalError<T> for Result<T, ring_error::Unspecified> {
	fn _err(self) -> Result<T, Error> {
		self.map_err(|_| Error::RingUnspecified)
	}
}

#[cfg(feature = "pem")]
impl<T> ExternalError<T> for Result<T, pem::PemError> {
	fn _err(self) -> Result<T, Error> {
		self.map_err(|e| Error::PemError(e.to_string()))
	}
}

/// A public key
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SubjectPublicKeyInfo {
	pub(crate) alg: &'static PublicKeyAlgorithm,
	pub(crate) subject_public_key: Vec<u8>,
}

impl SubjectPublicKeyInfo {
	/// Create a `SubjectPublicKey` value from a PEM-encoded SubjectPublicKeyInfo string
	#[cfg(all(feature = "x509-parser", feature = "pem"))]
	pub fn from_pem(pem_str: &str) -> Result<Self, Error> {
		Self::from_der(&pem::parse(pem_str)._err()?.into_contents())
	}

	/// Create a `SubjectPublicKey` value from DER-encoded SubjectPublicKeyInfo bytes
	#[cfg(feature = "x509-parser")]
	pub fn from_der(spki_der: &[u8]) -> Result<Self, Error> {
		use x509_parser::prelude::FromDer;
		use x509_parser::x509::SubjectPublicKeyInfo;

		let (rem, spki) =
			SubjectPublicKeyInfo::from_der(spki_der).map_err(|e| Error::X509(e.to_string()))?;
		if !rem.is_empty() {
			return Err(Error::X509(
				"trailing bytes in SubjectPublicKeyInfo".to_string(),
			));
		}

		Ok(Self {
			alg: PublicKeyAlgorithm::from_alg_id(&spki.algorithm)?,
			subject_public_key: Vec::from(spki.subject_public_key.as_ref()),
		})
	}
}

impl PublicKeyData for SubjectPublicKeyInfo {
	fn der_bytes(&self) -> &[u8] {
		&self.subject_public_key
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		self.alg
	}
}

impl<K: PublicKeyData + ?Sized> PublicKeyData for &K {
	fn der_bytes(&self) -> &[u8] {
		(*self).der_bytes()
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		(*self).key_algorithm()
	}
}

/// The public key data of a key pair
pub trait PublicKeyData {
	/// The public key data in DER format
	///
	/// The key is formatted according to the X.509 SubjectPublicKeyInfo struct.
	/// See [RFC 5280 section 4.1](https://tools.ietf.org/html/rfc5280#section-4.1).
	fn subject_public_key_info(&self) -> Vec<u8> {
		yasna::construct_der(|writer| serialize_public_key_der(self, writer))
	}

	/// The public key in DER format
	fn der_bytes(&self) -> &[u8];

	/// The algorithm of the public key
	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm;
}

/// Serialize private key to PEM format
#[cfg(feature = "pem")]
pub fn serialize_private_key_pem(key: &PrivateKeyDer<'_>) -> Result<String, Error> {
	let tag = match key {
		PrivateKeyDer::Pkcs8(_) => "PRIVATE KEY",
		PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
		PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
		_ => return Err(Error::CouldNotParseKeyPair),
	};

	let p = Pem::new(tag, key.secret_der());
	Ok(pem::encode_config(&p, ENCODE_CONFIG))
}

pub(crate) fn serialize_public_key_der(key: &(impl PublicKeyData + ?Sized), writer: DERWriter) {
	writer.write_sequence(|writer| {
		key.key_algorithm().write_alg_id(writer.next());
		let pk = key.der_bytes();
		writer.next().write_bitvec_bytes(pk, pk.len() * 8);
	})
}

#[cfg(all(test, feature = "crypto"))]
mod test {
	#[cfg(feature = "aws_lc_rs")]
	use aws_lc_rs::signature::{
		UnparsedPublicKey, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING,
	};

	use super::*;
	use crate::ring_like::rand::SystemRandom;
	use crate::ring_like::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

	#[cfg(all(feature = "x509-parser", feature = "pem"))]
	#[test]
	fn test_subject_public_key_parsing() {
		for alg in [
			&ED25519,
			&ECDSA_P256_SHA256,
			&ECDSA_P384_SHA384,
			#[cfg(feature = "aws_lc_rs")]
			&ECDSA_P521_SHA512,
			#[cfg(feature = "aws_lc_rs")]
			&RSA_PKCS1_SHA256,
		] {
			let (kp, _) = KeyPair::generate_for(alg).expect("keygen");
			let pem = kp.public_key_pem();
			let der = kp.subject_public_key_info();

			let pkd_pem = SubjectPublicKeyInfo::from_pem(&pem).expect("from pem");
			assert_eq!(kp.der_bytes(), pkd_pem.der_bytes());

			let pkd_der = SubjectPublicKeyInfo::from_der(&der).expect("from der");
			assert_eq!(kp.der_bytes(), pkd_der.der_bytes());

			// Several signature algorithms can share an SPKI encoding, so this recovery is
			// only unambiguous because it resolves to a key algorithm.
			assert_eq!(pkd_der.key_algorithm(), alg.key_algorithm());
			assert_eq!(pkd_der.subject_public_key_info(), der);
		}
	}

	#[test]
	fn test_algorithm() {
		let rng = SystemRandom::new();
		let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
		let der = pkcs8.as_ref().to_vec();

		let key_pair = KeyPair::try_from(der).unwrap();
		assert_eq!(key_pair.algorithm(), &crate::sig_alg::ECDSA_SHA256);
		assert_eq!(key_pair.key_algorithm(), &crate::key_alg::ECDSA_P256);
	}

	#[test]
	fn test_load_with_algorithm() {
		for alg in [
			&ED25519,
			&ECDSA_P256_SHA256,
			&ECDSA_P384_SHA384,
			#[cfg(feature = "aws_lc_rs")]
			&ECDSA_P521_SHA512,
			#[cfg(feature = "aws_lc_rs")]
			&RSA_PKCS1_SHA256,
		] {
			let (key_pair, der) = KeyPair::generate_for(alg).unwrap();
			let PrivateKeyDer::Pkcs8(pkcs8) = &der else {
				panic!("expected a PKCS#8 key");
			};

			let check = |kp: KeyPair| {
				assert_eq!(kp.der_bytes(), key_pair.der_bytes());
				assert!(kp.compatible_algs().eq([alg]));
			};
			check(KeyPair::from_pkcs8_der_and_sign_algo(pkcs8, alg).unwrap());
			check(KeyPair::from_der_and_sign_algo(&der, alg).unwrap());
			#[cfg(feature = "pem")]
			{
				let pem = serialize_private_key_pem(&der).unwrap();
				check(KeyPair::from_pkcs8_pem_and_sign_algo(&pem, alg).unwrap());
				check(KeyPair::from_pem_and_sign_algo(&pem, alg).unwrap());
			}
		}
	}

	#[cfg(feature = "aws_lc_rs")]
	#[test]
	fn test_pqdsa_keypair_roundtrip() {
		let algorithms = [
			(&ML_DSA_44, &ML_DSA_44_SIGNING, &signature::ML_DSA_44),
			(&ML_DSA_65, &ML_DSA_65_SIGNING, &signature::ML_DSA_65),
			(&ML_DSA_87, &ML_DSA_87_SIGNING, &signature::ML_DSA_87),
		];
		for (alg, signing_alg, verification_alg) in algorithms {
			let original = PqdsaKeyPair::generate(signing_alg).unwrap();
			let der = original.to_pkcs8v1().unwrap();
			let pkcs8 = PrivatePkcs8KeyDer::from(der.as_ref());
			let public_key = original.public_key().as_ref();
			for imported in [
				KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, alg).unwrap(),
				KeyPair::try_from(&pkcs8).unwrap(),
			] {
				assert!(imported.is_compatible(alg));
				assert_eq!(imported.public_key_raw(), public_key);

				let message = b"PKCS#8 round trip";
				let sig = imported.sign(message).unwrap();
				UnparsedPublicKey::new(verification_alg, public_key)
					.verify(message, &sig)
					.unwrap();
			}

			for (other, ..) in algorithms {
				if other != alg {
					assert!(
						KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, other).is_err(),
						"{alg:?} key accepted as {other:?}"
					);
				}
			}
		}
	}

	#[cfg(feature = "aws_lc_rs")]
	#[test]
	fn ml_dsa_from_der_and_sign_algo() {
		for alg in [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87] {
			let (original, der) = KeyPair::generate_for(alg).unwrap();
			let imported = KeyPair::from_der_and_sign_algo(&der, alg).unwrap();
			assert_eq!(
				imported.subject_public_key_info(),
				original.subject_public_key_info()
			);
		}
	}

	#[cfg(all(feature = "aws_lc_rs", feature = "pem"))]
	#[test]
	fn ml_dsa_from_pem() {
		for alg in [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87] {
			let (original, der) = KeyPair::generate_for(alg).unwrap();
			let pem = serialize_private_key_pem(&der).unwrap();
			for imported in [
				KeyPair::from_pem(&pem).unwrap(),
				KeyPair::from_pem_and_sign_algo(&pem, alg).unwrap(),
				KeyPair::from_pkcs8_pem_and_sign_algo(&pem, alg).unwrap(),
			] {
				assert_eq!(
					imported.subject_public_key_info(),
					original.subject_public_key_info()
				);
			}
		}
	}

	#[cfg(feature = "aws_lc_rs")]
	#[test]
	fn ml_dsa_import_rejects_incompatible_keys() {
		let (_, der) = KeyPair::generate_for(&ML_DSA_44).unwrap();
		assert!(KeyPair::from_der_and_sign_algo(&der, &ML_DSA_65).is_err());

		for key in [
			PrivateKeyDer::Pkcs1(der.secret_der().into()),
			PrivateKeyDer::Sec1(der.secret_der().into()),
		] {
			assert!(matches!(
				KeyPair::try_from(&key),
				Err(Error::CouldNotParseKeyPair)
			));
			assert!(matches!(
				KeyPair::from_der_and_sign_algo(&key, &ML_DSA_44),
				Err(Error::CouldNotParseKeyPair)
			));
		}
	}

	#[test]
	fn test_mismatched_signature_algorithm() {
		struct Mismatched(KeyPair);

		impl PublicKeyData for Mismatched {
			fn der_bytes(&self) -> &[u8] {
				self.0.der_bytes()
			}

			fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
				self.0.key_algorithm()
			}
		}

		impl SigningKey for Mismatched {
			fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
				self.0.sign(msg)
			}

			fn algorithm(&self) -> &'static SignatureAlgorithm {
				&crate::sig_alg::RSA_PKCS1_SHA256
			}
		}

		let (key_pair, _) = KeyPair::generate_for(&ECDSA_P256_SHA256).unwrap();
		let result = crate::CertificateParams::default().self_signed(&Mismatched(key_pair));
		assert_eq!(result.unwrap_err(), Error::SignatureAlgorithmMismatch);
	}

	#[cfg(not(feature = "aws_lc_rs"))]
	#[test]
	fn test_unsupported_algorithm() {
		assert!(matches!(
			KeyPair::generate_for(&ECDSA_P521_SHA512),
			Err(Error::KeyPairAlgorithmUnavailable)
		));
	}
}
