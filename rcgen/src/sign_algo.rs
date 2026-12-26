use std::fmt;
use std::hash::{Hash, Hasher};

#[cfg(feature = "aws_lc_rs")]
use aws_lc_rs::signature::PqdsaSigningAlgorithm;
use yasna::models::ObjectIdentifier;
use yasna::DERWriter;

#[cfg(feature = "crypto")]
use crate::key_pair::SUPPORTED_ALGORITHMS;
#[cfg(feature = "crypto")]
use crate::ring_like::signature::{EcdsaSigningAlgorithm, EdDSAParameters, RsaEncoding};
#[cfg(any(feature = "crypto", feature = "x509-parser"))]
use crate::Error;

/// The algorithm of a public key, as identified in a `SubjectPublicKeyInfo`
#[derive(Clone)]
pub struct PublicKeyAlgorithm {
	name: &'static str,
	pub(crate) family: KeyFamily,
	oid_components: &'static [u64],
	params: PublicKeyParameters,
}

impl PublicKeyAlgorithm {
	/// Retrieve the `PublicKeyAlgorithm` matching a parsed `AlgorithmIdentifier`
	#[cfg(feature = "x509-parser")]
	pub(crate) fn from_alg_id(
		alg_id: &x509_parser::x509::AlgorithmIdentifier<'_>,
	) -> Result<&'static Self, Error> {
		use x509_parser::prelude::FromDer;

		Self::ALGORITHMS
			.iter()
			.find(|alg| {
				let der = yasna::construct_der(|writer| alg.write_alg_id(writer));
				let Ok((rest, parsed)) = x509_parser::x509::AlgorithmIdentifier::from_der(&der)
				else {
					return false;
				};
				rest.is_empty() && &parsed == alg_id
			})
			.copied()
			.ok_or(Error::UnsupportedPublicKeyAlgorithm)
	}

	/// Writes the algorithm identifier as it appears inside a `SubjectPublicKeyInfo`
	pub(crate) fn write_alg_id(&self, writer: DERWriter) {
		writer.write_sequence(|writer| {
			writer
				.next()
				.write_oid(&ObjectIdentifier::from_slice(self.oid_components));
			match self.params {
				PublicKeyParameters::Absent => {},
				PublicKeyParameters::Null => writer.next().write_null(),
				PublicKeyParameters::NamedCurve(curve) => writer
					.next()
					.write_oid(&ObjectIdentifier::from_slice(curve)),
			}
		});
	}

	#[cfg(any(feature = "x509-parser", test))]
	pub(crate) const ALGORITHMS: &[&PublicKeyAlgorithm] = &[
		&key_alg::RSA,
		&key_alg::ECDSA_P256,
		&key_alg::ECDSA_P384,
		&key_alg::ECDSA_P521,
		&key_alg::ED25519,
		&key_alg::ML_DSA_44,
		&key_alg::ML_DSA_65,
		&key_alg::ML_DSA_87,
	];
}

impl fmt::Debug for PublicKeyAlgorithm {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		f.debug_struct("PublicKeyAlgorithm")
			.field("name", &self.name)
			.finish_non_exhaustive()
	}
}

impl PartialEq for PublicKeyAlgorithm {
	fn eq(&self, other: &Self) -> bool {
		(self.oid_components, self.params) == (other.oid_components, other.params)
	}
}

impl Eq for PublicKeyAlgorithm {}

/// The `Hash` trait is not derived, but implemented according to impl of the `PartialEq` trait
impl Hash for PublicKeyAlgorithm {
	fn hash<H: Hasher>(&self, state: &mut H) {
		(self.oid_components, self.params).hash(state);
	}
}

/// The list of supported public key algorithms
pub mod key_alg {
	use super::{KeyFamily, PublicKeyAlgorithm, PublicKeyParameters};
	use crate::oid::*;

	/// RSA public keys, as per [RFC 4055](https://tools.ietf.org/html/rfc4055)
	pub const RSA: PublicKeyAlgorithm = PublicKeyAlgorithm {
		name: "RSA",
		family: KeyFamily::Rsa,
		oid_components: RSA_ENCRYPTION,
		params: PublicKeyParameters::Null,
	};

	/// ECDSA public keys on the P-256 curve, as per [RFC 5480](https://tools.ietf.org/html/rfc5480)
	pub const ECDSA_P256: PublicKeyAlgorithm = PublicKeyAlgorithm {
		name: "ECDSA_P256",
		family: KeyFamily::Ecdsa,
		oid_components: EC_PUBLIC_KEY,
		params: PublicKeyParameters::NamedCurve(EC_SECP_256_R1),
	};

	/// ECDSA public keys on the P-384 curve, as per [RFC 5480](https://tools.ietf.org/html/rfc5480)
	pub const ECDSA_P384: PublicKeyAlgorithm = PublicKeyAlgorithm {
		name: "ECDSA_P384",
		family: KeyFamily::Ecdsa,
		oid_components: EC_PUBLIC_KEY,
		params: PublicKeyParameters::NamedCurve(EC_SECP_384_R1),
	};

	/// ECDSA public keys on the P-521 curve, as per [RFC 5480](https://tools.ietf.org/html/rfc5480)
	///
	/// Signing with such a key is only supported with the `aws_lc_rs` backend.
	pub const ECDSA_P521: PublicKeyAlgorithm = PublicKeyAlgorithm {
		name: "ECDSA_P521",
		family: KeyFamily::Ecdsa,
		oid_components: EC_PUBLIC_KEY,
		params: PublicKeyParameters::NamedCurve(EC_SECP_521_R1),
	};

	/// Ed25519 public keys, as per [RFC 8410](https://tools.ietf.org/html/rfc8410)
	pub const ED25519: PublicKeyAlgorithm = PublicKeyAlgorithm {
		name: "ED25519",
		family: KeyFamily::Ed25519,
		// id-Ed25519 in RFC 8410
		oid_components: &[1, 3, 101, 112],
		params: PublicKeyParameters::Absent,
	};

	/// ML-DSA-44 public keys, as per [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)
	///
	/// Signing with such a key is only supported with the `aws_lc_rs` backend.
	pub const ML_DSA_44: PublicKeyAlgorithm = PublicKeyAlgorithm {
		name: "ML_DSA_44",
		family: KeyFamily::MlDsa44,
		oid_components: crate::oid::ML_DSA_44,
		params: PublicKeyParameters::Absent,
	};

	/// ML-DSA-65 public keys, as per [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)
	///
	/// Signing with such a key is only supported with the `aws_lc_rs` backend.
	pub const ML_DSA_65: PublicKeyAlgorithm = PublicKeyAlgorithm {
		name: "ML_DSA_65",
		family: KeyFamily::MlDsa65,
		oid_components: crate::oid::ML_DSA_65,
		params: PublicKeyParameters::Absent,
	};

	/// ML-DSA-87 public keys, as per [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)
	///
	/// Signing with such a key is only supported with the `aws_lc_rs` backend.
	pub const ML_DSA_87: PublicKeyAlgorithm = PublicKeyAlgorithm {
		name: "ML_DSA_87",
		family: KeyFamily::MlDsa87,
		oid_components: crate::oid::ML_DSA_87,
		params: PublicKeyParameters::Absent,
	};
}

/// Signature algorithm type
#[derive(Clone)]
pub struct SignatureAlgorithm {
	name: &'static str,
	pub(crate) family: KeyFamily,
	oid_components: &'static [u64],
	params: SignatureAlgorithmParams,
}

impl fmt::Debug for SignatureAlgorithm {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "{}", self.name)
	}
}

impl PartialEq for SignatureAlgorithm {
	fn eq(&self, other: &Self) -> bool {
		(self.oid_components, self.params) == (other.oid_components, other.params)
	}
}

impl Eq for SignatureAlgorithm {}

/// The `Hash` trait is not derived, but implemented according to impl of the `PartialEq` trait
impl Hash for SignatureAlgorithm {
	fn hash<H: Hasher>(&self, state: &mut H) {
		// see SignatureAlgorithm::eq(), just these fields are compared
		(self.oid_components, self.params).hash(state);
	}
}

impl SignatureAlgorithm {
	/// The supported signature algorithm matching a parsed `AlgorithmIdentifier`
	#[cfg(all(feature = "crypto", feature = "x509-parser"))]
	pub(crate) fn from_alg_id(
		alg_id: &x509_parser::x509::AlgorithmIdentifier<'_>,
	) -> Result<&'static Self, Error> {
		use x509_parser::prelude::FromDer;

		Self::ALGORITHMS
			.iter()
			.find(|alg| {
				let der = yasna::construct_der(|writer| alg.write_alg_ident(writer));
				let Ok((rest, parsed)) = x509_parser::x509::AlgorithmIdentifier::from_der(&der)
				else {
					return false;
				};
				rest.is_empty() && &parsed == alg_id
			})
			.copied()
			.ok_or(Error::UnsupportedSignatureAlgorithm)
	}

	/// Writes the algorithm identifier as it appears inside a signature
	pub(crate) fn write_alg_ident(&self, writer: DERWriter) {
		writer.write_sequence(|writer| {
			writer.next().write_oid(&self.alg_ident_oid());
			match self.params {
				SignatureAlgorithmParams::None => (),
				SignatureAlgorithmParams::Null => {
					writer.next().write_null();
				},
			}
		});
	}

	fn alg_ident_oid(&self) -> ObjectIdentifier {
		ObjectIdentifier::from_slice(self.oid_components)
	}

	#[cfg(any(all(feature = "crypto", feature = "x509-parser"), test))]
	pub(crate) const ALGORITHMS: &[&SignatureAlgorithm] = &[
		&sig_alg::RSA_PKCS1_SHA256,
		&sig_alg::RSA_PKCS1_SHA384,
		&sig_alg::RSA_PKCS1_SHA512,
		&sig_alg::ECDSA_SHA256,
		&sig_alg::ECDSA_SHA384,
		&sig_alg::ECDSA_SHA512,
		&sig_alg::ED25519,
		&sig_alg::ML_DSA_44,
		&sig_alg::ML_DSA_65,
		&sig_alg::ML_DSA_87,
	];
}

/// The list of supported signature algorithms
pub mod sig_alg {
	use super::{KeyFamily, SignatureAlgorithm, SignatureAlgorithmParams};

	/// RSA signing with PKCS#1 1.5 padding and SHA-256 hashing as per [RFC 4055](https://tools.ietf.org/html/rfc4055)
	pub const RSA_PKCS1_SHA256: SignatureAlgorithm = SignatureAlgorithm {
		name: "RSA_PKCS1_SHA256",
		family: KeyFamily::Rsa,
		// sha256WithRSAEncryption in RFC 4055
		oid_components: &[1, 2, 840, 113549, 1, 1, 11],
		params: SignatureAlgorithmParams::Null,
	};

	/// RSA signing with PKCS#1 1.5 padding and SHA-384 hashing as per [RFC 4055](https://tools.ietf.org/html/rfc4055)
	pub const RSA_PKCS1_SHA384: SignatureAlgorithm = SignatureAlgorithm {
		name: "RSA_PKCS1_SHA384",
		family: KeyFamily::Rsa,
		// sha384WithRSAEncryption in RFC 4055
		oid_components: &[1, 2, 840, 113549, 1, 1, 12],
		params: SignatureAlgorithmParams::Null,
	};

	/// RSA signing with PKCS#1 1.5 padding and SHA-512 hashing as per [RFC 4055](https://tools.ietf.org/html/rfc4055)
	pub const RSA_PKCS1_SHA512: SignatureAlgorithm = SignatureAlgorithm {
		name: "RSA_PKCS1_SHA512",
		family: KeyFamily::Rsa,
		// sha512WithRSAEncryption in RFC 4055
		oid_components: &[1, 2, 840, 113549, 1, 1, 13],
		params: SignatureAlgorithmParams::Null,
	};

	/// ECDSA signing with SHA-256 hashing as per [RFC 5758](https://tools.ietf.org/html/rfc5758#section-3.2)
	pub const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm {
		name: "ECDSA_SHA256",
		family: KeyFamily::Ecdsa,
		// ecdsa-with-SHA256 in RFC 5758
		oid_components: &[1, 2, 840, 10045, 4, 3, 2],
		params: SignatureAlgorithmParams::None,
	};

	/// ECDSA signing with SHA-384 hashing as per [RFC 5758](https://tools.ietf.org/html/rfc5758#section-3.2)
	pub const ECDSA_SHA384: SignatureAlgorithm = SignatureAlgorithm {
		name: "ECDSA_SHA384",
		family: KeyFamily::Ecdsa,
		// ecdsa-with-SHA384 in RFC 5758
		oid_components: &[1, 2, 840, 10045, 4, 3, 3],
		params: SignatureAlgorithmParams::None,
	};

	/// ECDSA signing with SHA-512 hashing as per [RFC 5758](https://tools.ietf.org/html/rfc5758#section-3.2)
	pub const ECDSA_SHA512: SignatureAlgorithm = SignatureAlgorithm {
		name: "ECDSA_SHA512",
		family: KeyFamily::Ecdsa,
		// ecdsa-with-SHA512 in RFC 5758
		oid_components: &[1, 2, 840, 10045, 4, 3, 4],
		params: SignatureAlgorithmParams::None,
	};

	/// ED25519 curve signing as per [RFC 8410](https://tools.ietf.org/html/rfc8410)
	pub const ED25519: SignatureAlgorithm = SignatureAlgorithm {
		name: "ED25519",
		family: KeyFamily::Ed25519,
		// id-Ed25519 in RFC 8410
		oid_components: &[1, 3, 101, 112],
		params: SignatureAlgorithmParams::None,
	};

	/// ML-DSA-44 signing as per <https://www.ietf.org/archive/id/draft-ietf-lamps-dilithium-certificates-12.html#name-identifiers>.
	pub const ML_DSA_44: SignatureAlgorithm = SignatureAlgorithm {
		name: "ML_DSA_44",
		family: KeyFamily::MlDsa44,
		oid_components: crate::oid::ML_DSA_44,
		params: SignatureAlgorithmParams::None,
	};

	/// ML-DSA-65 signing as per <https://www.ietf.org/archive/id/draft-ietf-lamps-dilithium-certificates-12.html#name-identifiers>.
	pub const ML_DSA_65: SignatureAlgorithm = SignatureAlgorithm {
		name: "ML_DSA_65",
		family: KeyFamily::MlDsa65,
		oid_components: crate::oid::ML_DSA_65,
		params: SignatureAlgorithmParams::None,
	};

	/// ML-DSA-87 signing as per <https://www.ietf.org/archive/id/draft-ietf-lamps-dilithium-certificates-12.html#name-identifiers>.
	pub const ML_DSA_87: SignatureAlgorithm = SignatureAlgorithm {
		name: "ML_DSA_87",
		family: KeyFamily::MlDsa87,
		oid_components: crate::oid::ML_DSA_87,
		params: SignatureAlgorithmParams::None,
	};
}

/// A public-key and signature-algorithm configuration for [`KeyPair`].
///
/// A `KeyPairAlgorithm` pairs the [`PublicKeyAlgorithm`] used to encode a
/// key's `SubjectPublicKeyInfo` with the [`SignatureAlgorithm`] used by that
/// key to produce signatures. It is used when generating or loading rcgen's
/// built-in [`KeyPair`] implementation and selects the corresponding primitive
/// from the configured cryptographic backend.
///
/// This type describes configurations known to [`KeyPair`], not every
/// combination usable through the [`SigningKey`] interface. A custom
/// [`SigningKey`] reports its public-key and signature algorithms separately
/// and may support compatible combinations for which rcgen defines no
/// `KeyPairAlgorithm` constant.
///
/// Availability depends on the enabled cryptographic backend and operation.
/// The existence of a `KeyPairAlgorithm` value does not guarantee that the
/// configured backend can generate or load such a key.
///
/// [`KeyPair`]: crate::KeyPair
/// [`SigningKey`]: crate::SigningKey
#[derive(Clone, Copy)]
pub struct KeyPairAlgorithm {
	name: &'static str,
	key: &'static PublicKeyAlgorithm,
	signature: &'static SignatureAlgorithm,
}

impl KeyPairAlgorithm {
	/// The backend primitive implementing `alg`, or an error if the backend doesn't support it
	#[cfg(feature = "crypto")]
	pub(crate) fn signing_alg(&self) -> Result<SignAlgo, Error> {
		SUPPORTED_ALGORITHMS
			.iter()
			.find_map(|(supported, sign_alg)| (*supported == self).then_some(*sign_alg))
			.ok_or(Error::KeyPairAlgorithmUnavailable)
	}

	/// The algorithm of the key
	pub fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		self.key
	}

	/// The algorithm of the signatures the key produces
	pub fn signature_algorithm(&self) -> &'static SignatureAlgorithm {
		self.signature
	}

	#[cfg(test)]
	pub(crate) const ALGORITHMS: &[&KeyPairAlgorithm] = &[
		&algo::RSA_PKCS1_SHA256,
		&algo::RSA_PKCS1_SHA384,
		&algo::RSA_PKCS1_SHA512,
		&algo::ECDSA_P256_SHA256,
		&algo::ECDSA_P384_SHA384,
		&algo::ECDSA_P521_SHA256,
		&algo::ECDSA_P521_SHA384,
		&algo::ECDSA_P521_SHA512,
		&algo::ED25519,
		&algo::ML_DSA_44,
		&algo::ML_DSA_65,
		&algo::ML_DSA_87,
	];
}

impl fmt::Debug for KeyPairAlgorithm {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "{}", self.name)
	}
}

impl PartialEq for KeyPairAlgorithm {
	fn eq(&self, other: &Self) -> bool {
		(self.key, self.signature) == (other.key, other.signature)
	}
}

impl Eq for KeyPairAlgorithm {}

/// The `Hash` trait is not derived, but implemented according to impl of the `PartialEq` trait
impl Hash for KeyPairAlgorithm {
	fn hash<H: Hasher>(&self, state: &mut H) {
		(self.key, self.signature).hash(state);
	}
}

/// The list of supported key pair algorithms
pub(crate) mod algo {
	use super::*;

	/// RSA signing with PKCS#1 1.5 padding and SHA-256 hashing as per [RFC 4055](https://tools.ietf.org/html/rfc4055)
	pub const RSA_PKCS1_SHA256: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "RSA_PKCS1_SHA256",
		key: &key_alg::RSA,
		signature: &sig_alg::RSA_PKCS1_SHA256,
	};

	/// RSA signing with PKCS#1 1.5 padding and SHA-384 hashing as per [RFC 4055](https://tools.ietf.org/html/rfc4055)
	pub const RSA_PKCS1_SHA384: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "RSA_PKCS1_SHA384",
		key: &key_alg::RSA,
		signature: &sig_alg::RSA_PKCS1_SHA384,
	};

	/// RSA signing with PKCS#1 1.5 padding and SHA-512 hashing as per [RFC 4055](https://tools.ietf.org/html/rfc4055)
	pub const RSA_PKCS1_SHA512: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "RSA_PKCS1_SHA512",
		key: &key_alg::RSA,
		signature: &sig_alg::RSA_PKCS1_SHA512,
	};

	/// ECDSA signing using the P-256 curves and SHA-256 hashing as per [RFC 5758](https://tools.ietf.org/html/rfc5758#section-3.2)
	pub const ECDSA_P256_SHA256: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "ECDSA_P256_SHA256",
		key: &key_alg::ECDSA_P256,
		signature: &sig_alg::ECDSA_SHA256,
	};

	/// ECDSA signing using the P-384 curves and SHA-384 hashing as per [RFC 5758](https://tools.ietf.org/html/rfc5758#section-3.2)
	pub const ECDSA_P384_SHA384: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "ECDSA_P384_SHA384",
		key: &key_alg::ECDSA_P384,
		signature: &sig_alg::ECDSA_SHA384,
	};

	/// ECDSA signing using the P-521 curves and SHA-256 hashing as per [RFC 5758](https://tools.ietf.org/html/rfc5758#section-3.2)
	///
	/// Note that this algorithm is not widely supported, and is not supported in TLS 1.3.
	///
	/// Only supported with the `aws_lc_rs` backend.
	pub const ECDSA_P521_SHA256: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "ECDSA_P521_SHA256",
		key: &key_alg::ECDSA_P521,
		signature: &sig_alg::ECDSA_SHA256,
	};

	/// ECDSA signing using the P-521 curves and SHA-384 hashing as per [RFC 5758](https://tools.ietf.org/html/rfc5758#section-3.2)
	///
	/// Note that this algorithm is not widely supported, and is not supported in TLS 1.3.
	///
	/// Only supported with the `aws_lc_rs` backend.
	pub const ECDSA_P521_SHA384: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "ECDSA_P521_SHA384",
		key: &key_alg::ECDSA_P521,
		signature: &sig_alg::ECDSA_SHA384,
	};

	/// ECDSA signing using the P-521 curves and SHA-512 hashing as per [RFC 5758](https://tools.ietf.org/html/rfc5758#section-3.2)
	///
	/// Only supported with the `aws_lc_rs` backend.
	pub const ECDSA_P521_SHA512: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "ECDSA_P521_SHA512",
		key: &key_alg::ECDSA_P521,
		signature: &sig_alg::ECDSA_SHA512,
	};

	/// ED25519 curve signing as per [RFC 8410](https://tools.ietf.org/html/rfc8410)
	pub const ED25519: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "ED25519",
		key: &key_alg::ED25519,
		signature: &sig_alg::ED25519,
	};

	/// ML-DSA-44 signing as per <https://www.ietf.org/archive/id/draft-ietf-lamps-dilithium-certificates-12.html#name-identifiers>.
	///
	/// Only supported with the `aws_lc_rs` backend.
	pub const ML_DSA_44: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "ML_DSA_44",
		key: &key_alg::ML_DSA_44,
		signature: &sig_alg::ML_DSA_44,
	};

	/// ML-DSA-65 signing as per <https://www.ietf.org/archive/id/draft-ietf-lamps-dilithium-certificates-12.html#name-identifiers>.
	///
	/// Only supported with the `aws_lc_rs` backend.
	pub const ML_DSA_65: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "ML_DSA_65",
		key: &key_alg::ML_DSA_65,
		signature: &sig_alg::ML_DSA_65,
	};

	/// ML-DSA-87 signing as per <https://www.ietf.org/archive/id/draft-ietf-lamps-dilithium-certificates-12.html#name-identifiers>.
	///
	/// Only supported with the `aws_lc_rs` backend.
	pub const ML_DSA_87: KeyPairAlgorithm = KeyPairAlgorithm {
		name: "ML_DSA_87",
		key: &key_alg::ML_DSA_87,
		signature: &sig_alg::ML_DSA_87,
	};
}

#[cfg(feature = "crypto")]
#[derive(Clone, Copy, Debug)]
pub(crate) enum SignAlgo {
	EcDsa(&'static EcdsaSigningAlgorithm),
	EdDsa(&'static EdDSAParameters),
	#[cfg(feature = "aws_lc_rs")]
	PqDsa(&'static PqdsaSigningAlgorithm),
	Rsa(&'static dyn RsaEncoding),
}

/// The kind of key an algorithm applies to
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyFamily {
	Rsa,
	Ecdsa,
	Ed25519,
	// Each ML-DSA parameter set has its own key and signature algorithm
	MlDsa44,
	MlDsa65,
	MlDsa87,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SignatureAlgorithmParams {
	/// Omit the parameters
	None,
	/// Write null parameters
	Null,
}

/// The parameters of a public key's `AlgorithmIdentifier`
#[derive(Clone, Copy, PartialEq, Hash)]
enum PublicKeyParameters {
	/// Omit the parameters
	Absent,
	/// Write null parameters
	Null,
	/// Write a named curve OID
	NamedCurve(&'static [u64]),
}

#[cfg(test)]
mod tests {
	use std::collections::hash_map::DefaultHasher;
	use std::hash::{Hash, Hasher};

	use super::*;

	#[test]
	fn signature_algos_different() {
		// TODO unify this with test_key_params_mismatch.
		// Note that that test doesn't have a full list of signature
		// algorithms, as it has no access to the iter function.
		for (i, alg_i) in SignatureAlgorithm::ALGORITHMS.iter().enumerate() {
			for (j, alg_j) in SignatureAlgorithm::ALGORITHMS.iter().enumerate() {
				assert_eq!(
					alg_i == alg_j,
					i == j,
					"Algorithm relationship mismatch for algorithm index pair {i} and {j}"
				);
			}
		}
	}

	#[test]
	fn algo_hash_agrees_with_eq() {
		fn hash(value: &impl Hash) -> u64 {
			let mut hasher = DefaultHasher::new();
			value.hash(&mut hasher);
			hasher.finish()
		}

		for alg_i in SignatureAlgorithm::ALGORITHMS.iter() {
			for alg_j in SignatureAlgorithm::ALGORITHMS.iter() {
				assert!(alg_i != alg_j || hash(alg_i) == hash(alg_j));
			}
		}
		for alg_i in PublicKeyAlgorithm::ALGORITHMS.iter() {
			for alg_j in PublicKeyAlgorithm::ALGORITHMS.iter() {
				assert!(alg_i != alg_j || hash(alg_i) == hash(alg_j));
			}
		}
		for alg_i in KeyPairAlgorithm::ALGORITHMS.iter() {
			for alg_j in KeyPairAlgorithm::ALGORITHMS.iter() {
				assert!(alg_i != alg_j || hash(alg_i) == hash(alg_j));
			}
		}
	}

	#[cfg(all(feature = "crypto", feature = "x509-parser"))]
	#[test]
	fn signature_algorithm_requires_matching_params() {
		use x509_parser::prelude::FromDer;
		use yasna::models::ObjectIdentifier;

		let without_params = yasna::construct_der(|writer| {
			writer.write_sequence(|writer| {
				writer.next().write_oid(&ObjectIdentifier::from_slice(&[
					1, 2, 840, 113549, 1, 1, 11,
				]));
			});
		});
		let (rest, alg_id) =
			x509_parser::x509::AlgorithmIdentifier::from_der(&without_params).unwrap();
		assert!(rest.is_empty());
		assert_eq!(
			SignatureAlgorithm::from_alg_id(&alg_id).unwrap_err(),
			Error::UnsupportedSignatureAlgorithm
		);

		let with_null = yasna::construct_der(|writer| {
			writer.write_sequence(|writer| {
				writer.next().write_oid(&ObjectIdentifier::from_slice(&[
					1, 2, 840, 113549, 1, 1, 11,
				]));
				writer.next().write_null();
			});
		});
		let (rest, alg_id) = x509_parser::x509::AlgorithmIdentifier::from_der(&with_null).unwrap();
		assert!(rest.is_empty());
		assert_eq!(
			SignatureAlgorithm::from_alg_id(&alg_id).unwrap(),
			&sig_alg::RSA_PKCS1_SHA256
		);
	}
}
