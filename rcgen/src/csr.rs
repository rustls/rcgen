#[cfg(feature = "pem")]
use pem::Pem;
use pki_types::CertificateSigningRequestDer;

#[cfg(feature = "pem")]
use crate::ENCODE_CONFIG;
#[cfg(all(feature = "crypto", feature = "x509-parser"))]
use crate::{
	BasicConstraints, DistinguishedName, ExtendedKeyUsagePurpose, GeneralName, KeyUsagePurpose,
	PublicKeyAlgorithm, SignatureAlgorithm,
};
use crate::{Certificate, CertificateParams, Error, Issuer, SigningKey, SubjectPublicKeyInfo};

/// A certificate signing request (CSR) that can be encoded to PEM or DER.
///
/// A new certificate signing request is created by filling out a [`CertificateParams`] object
/// and then calling [`CertificateParams::serialize_request()`] or
/// [`CertificateParams::serialize_request_with_attributes()`] with a
/// [`crate::KeyPair`] (or other [`SigningKey`] capable trait).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateSigningRequest {
	pub(crate) der: CertificateSigningRequestDer<'static>,
}

impl CertificateSigningRequest {
	/// Get the PEM-encoded bytes of the certificate signing request.
	#[cfg(feature = "pem")]
	pub fn pem(&self) -> Result<String, Error> {
		let p = Pem::new("CERTIFICATE REQUEST", &*self.der);
		Ok(pem::encode_config(&p, ENCODE_CONFIG))
	}

	/// Get the DER-encoded bytes of the certificate signing request.
	///
	/// [`CertificateSigningRequestDer`] implements `Deref<Target = [u8]>` and `AsRef<[u8]>`,
	/// so you can easily extract the DER bytes from the return value.
	pub fn der(&self) -> &CertificateSigningRequestDer<'static> {
		&self.der
	}
}

impl From<CertificateSigningRequest> for CertificateSigningRequestDer<'static> {
	fn from(csr: CertificateSigningRequest) -> Self {
		csr.der
	}
}

/// Parameters for a certificate signing request
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateSigningRequestParams {
	/// Parameters for the certificate to be signed.
	pub params: CertificateParams,
	/// Public key to include in the certificate signing request.
	pub public_key: SubjectPublicKeyInfo,
}

impl CertificateSigningRequestParams {
	/// Parse and verify a certificate signing request from the ASCII PEM format
	///
	/// See [`from_der`](Self::from_der) for more details.
	#[cfg(all(feature = "pem", feature = "crypto", feature = "x509-parser"))]
	pub fn from_pem(pem_str: &str) -> Result<Self, Error> {
		let csr = pem::parse(pem_str).map_err(|_| Error::CouldNotParseCertificationRequest)?;
		Self::from_der(&csr.contents().into())
	}

	/// Parse and verify a certificate signing request from DER-encoded bytes
	///
	/// Currently, this supports the following extensions:
	/// - `Subject Alternative Name` (see [`GeneralName`])
	/// - `Key Usage` (see [`KeyUsagePurpose`])
	/// - `Extended Key Usage` (see [`ExtendedKeyUsagePurpose`])
	/// - `Basic Constraints` (see [`crate::PathLenConstraint`])
	///
	/// On encountering other extensions, this function will return [`Error::UnsupportedExtension`].
	/// If the request's signature is invalid, it will return
	/// [`Error::InvalidCertificationRequestSignature`].
	///
	/// The [`PemObject`] trait is often used to obtain a [`CertificateSigningRequestDer`] from
	/// PEM input. If you already have a byte slice containing DER, it can trivially be converted
	/// into [`CertificateSigningRequestDer`] using the [`Into`] trait.
	///
	/// [`PemObject`]: pki_types::pem::PemObject
	#[cfg(all(feature = "crypto", feature = "x509-parser"))]
	pub fn from_der(csr: &CertificateSigningRequestDer<'_>) -> Result<Self, Error> {
		use x509_parser::prelude::FromDer;

		let csr = x509_parser::certification_request::X509CertificationRequest::from_der(csr)
			.map_err(|_| Error::CouldNotParseCertificationRequest)?
			.1;
		let sig_alg = SignatureAlgorithm::from_alg_id(&csr.signature_algorithm)?;

		csr.verify_signature()
			.map_err(|_| Error::InvalidCertificationRequestSignature)?;

		let info = &csr.certification_request_info;

		let public_key = SubjectPublicKeyInfo {
			alg: PublicKeyAlgorithm::from_alg_id(&info.subject_pki.algorithm)?,
			subject_public_key: info.subject_pki.subject_public_key.data.to_vec(),
		};
		// x509-parser verifies RSA and Ed25519 signatures without checking the SPKI algorithm
		if sig_alg.family != public_key.alg.family {
			return Err(Error::SignatureAlgorithmMismatch);
		}

		let mut params = CertificateParams {
			distinguished_name: DistinguishedName::from_name(&info.subject)?,
			..CertificateParams::default()
		};

		if let Some(extensions) = csr.requested_extensions() {
			for ext in extensions {
				match ext {
					x509_parser::extensions::ParsedExtension::KeyUsage(key_usage) => {
						// This x509 parser stores flags in reversed bit BIT STRING order
						params.key_usages =
							KeyUsagePurpose::from_u16(key_usage.flags.reverse_bits());
					},
					x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) => {
						for name in &san.general_names {
							params
								.subject_alt_names
								.push(GeneralName::try_from_general(name)?);
						}
					},
					x509_parser::extensions::ParsedExtension::ExtendedKeyUsage(eku) => {
						if eku.any {
							params.insert_extended_key_usage(ExtendedKeyUsagePurpose::Any);
						}
						if eku.server_auth {
							params.insert_extended_key_usage(ExtendedKeyUsagePurpose::ServerAuth);
						}
						if eku.client_auth {
							params.insert_extended_key_usage(ExtendedKeyUsagePurpose::ClientAuth);
						}
						if eku.code_signing {
							params.insert_extended_key_usage(ExtendedKeyUsagePurpose::CodeSigning);
						}
						if eku.email_protection {
							params.insert_extended_key_usage(
								ExtendedKeyUsagePurpose::EmailProtection,
							);
						}
						if eku.time_stamping {
							params.insert_extended_key_usage(ExtendedKeyUsagePurpose::TimeStamping);
						}
						if eku.ocsp_signing {
							params.insert_extended_key_usage(ExtendedKeyUsagePurpose::OcspSigning);
						}
						if !eku.other.is_empty() {
							return Err(Error::UnsupportedExtension);
						}
					},
					x509_parser::extensions::ParsedExtension::BasicConstraints(bc) => {
						params.basic_constraints =
							Some(BasicConstraints::from_basic_constraints(bc)?);
					},
					_ => return Err(Error::UnsupportedExtension),
				}
			}
		}

		// Not yet handled:
		// * name_constraints
		// and any other extensions.

		Ok(Self { params, public_key })
	}

	/// Generate a new certificate based on the requested parameters, signed by the provided
	/// issuer.
	///
	/// The returned certificate will have its issuer field set to the subject of the provided
	/// `issuer`, and the authority key identifier extension will be populated using the subject
	/// public key of `issuer`. It will be signed by `issuer_key`.
	///
	/// Note that no validation of the `issuer` certificate is performed. Rcgen will not require
	/// the certificate to be a CA certificate, or have key usage extensions that allow signing.
	///
	/// The returned [`Certificate`] may be serialized using [`Certificate::der`] and
	/// [`Certificate::pem`].
	pub fn signed_by(&self, issuer: &Issuer<impl SigningKey>) -> Result<Certificate, Error> {
		Ok(Certificate {
			der: self
				.params
				.serialize_der_with_signer(&self.public_key, issuer)?,
		})
	}
}

#[cfg(all(test, feature = "crypto", feature = "x509-parser"))]
mod tests {
	use x509_parser::certification_request::X509CertificationRequest;
	use x509_parser::prelude::{FromDer, ParsedExtension};

	use crate::{
		BasicConstraints, CertificateParams, CertificateSigningRequestParams,
		ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PathLenConstraint,
	};

	#[test]
	fn dont_write_sans_extension_if_no_sans_are_present() {
		let mut params = CertificateParams::default();
		params.key_usages.push(KeyUsagePurpose::DigitalSignature);
		let (key_pair, _) = KeyPair::generate().unwrap();
		let csr = params.serialize_request(&key_pair).unwrap();
		let (_, parsed_csr) = X509CertificationRequest::from_der(csr.der()).unwrap();
		assert!(!parsed_csr
			.requested_extensions()
			.unwrap()
			.any(|ext| matches!(ext, ParsedExtension::SubjectAlternativeName(_))));
	}

	#[test]
	fn write_extension_request_if_ekus_are_present() {
		let mut params = CertificateParams::default();
		params
			.extended_key_usages
			.push(ExtendedKeyUsagePurpose::ClientAuth);
		let (key_pair, _) = KeyPair::generate().unwrap();
		let csr = params.serialize_request(&key_pair).unwrap();
		let (_, parsed_csr) = X509CertificationRequest::from_der(csr.der()).unwrap();
		let requested_extensions = parsed_csr
			.requested_extensions()
			.unwrap()
			.collect::<Vec<_>>();
		assert!(matches!(
			requested_extensions.first().unwrap(),
			ParsedExtension::ExtendedKeyUsage(_)
		));
	}

	#[test]
	fn write_basic_constraints_if_present() {
		use x509_parser::extensions::BasicConstraints as B;

		let params = CertificateParams {
			basic_constraints: Some(BasicConstraints::EndEntity),
			..Default::default()
		};
		let (key_pair, _) = KeyPair::generate().unwrap();
		let csr = params.serialize_request(&key_pair).unwrap();
		let (_, parsed_csr) = X509CertificationRequest::from_der(csr.der()).unwrap();
		let requested_extensions = parsed_csr
			.requested_extensions()
			.unwrap()
			.collect::<Vec<_>>();

		assert!(matches!(
			requested_extensions.first().unwrap(),
			ParsedExtension::BasicConstraints(B {
				ca: false,
				path_len_constraint: None
			})
		));
	}

	#[test]
	fn serialize_and_deserialize_eq_basic_constraints() {
		let params = CertificateParams {
			basic_constraints: Some(BasicConstraints::Ca(PathLenConstraint::Constrained(10))),
			..Default::default()
		};
		let (key_pair, _) = KeyPair::generate().unwrap();
		let csr = params.serialize_request(&key_pair).unwrap();
		let csr_de = CertificateSigningRequestParams::from_der(csr.der()).unwrap();

		assert_eq!(csr_de.params.basic_constraints, params.basic_constraints);
	}

	#[test]
	fn reject_signature_algorithm_unsuited_to_key() {
		use crate::ring_like::rand::SystemRandom;
		use crate::ring_like::signature::{Ed25519KeyPair, KeyPair as _};
		use crate::{key_alg, sig_alg, Error, PublicKeyData, SubjectPublicKeyInfo};

		let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
		let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
		// An Ed25519 key whose SPKI claims to be P-256, which rcgen won't produce itself
		let spki = SubjectPublicKeyInfo {
			alg: &key_alg::ECDSA_P256,
			subject_public_key: key.public_key().as_ref().to_vec(),
		};

		let info = yasna::construct_der(|writer| {
			writer.write_sequence(|writer| {
				writer.next().write_u8(0);
				writer.next().write_sequence(|_| {});
				writer.next().write_der(&spki.subject_public_key_info());
				writer
					.next()
					.write_tagged_implicit(yasna::Tag::context(0), |writer| {
						writer.write_set(|_| {})
					});
			})
		});
		let signature = key.sign(&info);
		let csr = yasna::construct_der(|writer| {
			writer.write_sequence(|writer| {
				writer.next().write_der(&info);
				sig_alg::ED25519.write_alg_ident(writer.next());
				let signature = signature.as_ref();
				writer
					.next()
					.write_bitvec_bytes(signature, signature.len() * 8);
			})
		});

		assert_eq!(
			CertificateSigningRequestParams::from_der(&csr.into()).unwrap_err(),
			Error::SignatureAlgorithmMismatch
		);
	}

	#[test]
	fn reject_signature_algorithm_with_unexpected_params() {
		use yasna::models::ObjectIdentifier;

		use crate::{Error, KeyPair, PublicKeyData, SigningKey};

		let (key_pair, _) = KeyPair::generate_for(&crate::ECDSA_P256_SHA256).unwrap();
		assert_eq!(key_pair.algorithm(), &crate::sig_alg::ECDSA_SHA256);
		let info = yasna::construct_der(|writer| {
			writer.write_sequence(|writer| {
				writer.next().write_u8(0);
				writer.next().write_sequence(|_| {});
				writer.next().write_der(&key_pair.subject_public_key_info());
				writer
					.next()
					.write_tagged_implicit(yasna::Tag::context(0), |writer| {
						writer.write_set(|_| {})
					});
			});
		});
		let signature = key_pair.sign(&info).unwrap();
		let csr = yasna::construct_der(|writer| {
			writer.write_sequence(|writer| {
				writer.next().write_der(&info);
				// ecdsa-with-SHA256 requires absent parameters (RFC 5758), not NULL.
				writer.next().write_sequence(|writer| {
					writer
						.next()
						.write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 4, 3, 2]));
					writer.next().write_null();
				});
				writer
					.next()
					.write_bitvec_bytes(&signature, signature.len() * 8);
			});
		});

		assert_eq!(
			CertificateSigningRequestParams::from_der(&csr.into()).unwrap_err(),
			Error::UnsupportedSignatureAlgorithm
		);
	}
}
