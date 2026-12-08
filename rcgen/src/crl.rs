#[cfg(feature = "pem")]
use pem::Pem;
use pki_types::CertificateRevocationListDer;
use time::OffsetDateTime;
use yasna::{DERWriter, Tag};

use crate::extension::{AuthorityKeyIdentifier, Criticality, Extensions, StaticExtension};
use crate::key_pair::sign_der;
#[cfg(feature = "pem")]
use crate::ENCODE_CONFIG;
use crate::{
	dt_to_generalized, oid, write_distinguished_name, write_dt_utc_or_generalized,
	CrlDistributionPoint, Error, Issuer, KeyIdMethod, KeyUsagePurpose, SerialNumber, SigningKey,
};

/// A certificate revocation list (CRL)
///
/// ## Example
///
/// ```
/// extern crate rcgen;
/// use rcgen::*;
///
/// #[cfg(not(feature = "crypto"))]
/// struct MyKeyPair { public_key: Vec<u8> }
/// #[cfg(not(feature = "crypto"))]
/// impl SigningKey for MyKeyPair {
///   fn sign(&self, _: &[u8]) -> Result<Vec<u8>, rcgen::Error> { Ok(vec![]) }
///   fn algorithm(&self) -> &'static SignatureAlgorithm { &sig_alg::ED25519 }
/// }
/// #[cfg(not(feature = "crypto"))]
/// impl PublicKeyData for MyKeyPair {
///   fn der_bytes(&self) -> &[u8] { &self.public_key }
///   fn key_algorithm(&self) -> &'static PublicKeyAlgorithm { &key_alg::ED25519 }
/// }
/// # fn main () {
/// // Generate a CRL issuer.
/// let mut issuer_params = CertificateParams::new(vec!["crl.issuer.example.com".to_string()]).unwrap();
/// issuer_params.serial_number = Some(SerialNumber::from(9999));
/// issuer_params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
/// issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::CrlSign];
/// #[cfg(feature = "crypto")]
/// let (key_pair, _) = KeyPair::generate().unwrap();
/// #[cfg(not(feature = "crypto"))]
/// let key_pair = MyKeyPair { public_key: vec![] };
/// let issuer = Issuer::new(issuer_params, key_pair);
///
/// // Describe a revoked certificate.
/// let mut revoked_cert = RevokedCertParams::new(SerialNumber::from(9999), date_time_ymd(2024, 06, 17));
/// revoked_cert.reason_code = Some(RevocationReason::KeyCompromise);
///
/// // Create a CRL signed by the issuer, revoking revoked_cert.
/// let mut crl = CertificateRevocationListParams::new(
///     date_time_ymd(2023, 06, 17),
///     date_time_ymd(2024, 06, 17),
///     SerialNumber::from(1234),
///     #[cfg(feature = "crypto")]
///     KeyIdMethod::Sha256,
///     #[cfg(not(feature = "crypto"))]
///     KeyIdMethod::PreSpecified(vec![]),
/// );
/// crl.revoked_certs = vec![revoked_cert];
/// crl.signed_by(&issuer).unwrap();
///# }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateRevocationList {
	der: CertificateRevocationListDer<'static>,
}

impl CertificateRevocationList {
	/// Get the CRL in PEM encoded format.
	#[cfg(feature = "pem")]
	pub fn pem(&self) -> Result<String, Error> {
		let p = Pem::new("X509 CRL", &*self.der);
		Ok(pem::encode_config(&p, ENCODE_CONFIG))
	}

	/// Get the CRL in DER encoded format.
	///
	/// [`CertificateRevocationListDer`] implements `Deref<Target = [u8]>` and `AsRef<[u8]>`,
	/// so you can easily extract the DER bytes from the return value.
	pub fn der(&self) -> &CertificateRevocationListDer<'static> {
		&self.der
	}
}

impl From<CertificateRevocationList> for CertificateRevocationListDer<'static> {
	fn from(crl: CertificateRevocationList) -> Self {
		crl.der
	}
}

/// Identifies the reason a certificate was revoked.
/// See [RFC 5280 §5.3.1][1]
///
/// [1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1>
#[allow(missing_docs)] // Not much to add above the code name.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RevocationReason {
	Unspecified = 0,
	KeyCompromise = 1,
	CaCompromise = 2,
	AffiliationChanged = 3,
	Superseded = 4,
	CessationOfOperation = 5,
	CertificateHold = 6,
	// 7 is not defined.
	RemoveFromCrl = 8,
	PrivilegeWithdrawn = 9,
	AaCompromise = 10,
}

impl StaticExtension for RevocationReason {
	fn write_value(&self, writer: DERWriter) {
		/*
		   CRLReason ::= ENUMERATED {
				unspecified             (0),
				keyCompromise           (1),
				cACompromise            (2),
				affiliationChanged      (3),
				superseded              (4),
				cessationOfOperation    (5),
				certificateHold         (6),
					 -- value 7 is not used
				removeFromCRL           (8),
				privilegeWithdrawn      (9),
				aACompromise           (10) }
		*/
		writer.write_enum(*self as i64);
	}

	// RFC 5280 §5.3.1: "The reasonCode is a non-critical CRL entry extension".
	const CRITICALITY: Criticality = Criticality::NonCritical;

	const OID: &'static [u64] = oid::CRL_REASONS;
}

/// Parameters used for certificate revocation list (CRL) generation
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateRevocationListParams {
	/// Issue date of the CRL.
	pub this_update: OffsetDateTime,
	/// The date by which the next CRL will be issued.
	pub next_update: OffsetDateTime,
	/// A monotonically increasing sequence number for a given CRL scope and issuer.
	pub crl_number: SerialNumber,
	/// An optional CRL extension identifying the CRL distribution point and scope for a
	/// particular CRL as described in RFC 5280 Section 5.2.5[^1].
	///
	/// [^1]: <https://datatracker.ietf.org/doc/html/rfc5280#section-5.2.5>
	pub issuing_distribution_point: Option<CrlIssuingDistributionPoint>,
	/// A list of zero or more parameters describing revoked certificates included in the CRL.
	pub revoked_certs: Vec<RevokedCertParams>,
	/// Method to generate key identifiers from public keys
	///
	/// Defaults to SHA-256.
	pub key_identifier_method: KeyIdMethod,
}

impl CertificateRevocationListParams {
	/// Construct a new `CertificateRevocationListParams` with the given parameters.
	pub fn new(
		this_update: OffsetDateTime,
		next_update: OffsetDateTime,
		crl_number: SerialNumber,
		key_identifier_method: KeyIdMethod,
	) -> Self {
		Self {
			this_update,
			next_update,
			crl_number,
			issuing_distribution_point: None,
			revoked_certs: Vec::new(),
			key_identifier_method,
		}
	}

	/// Serializes the certificate revocation list (CRL).
	///
	/// Including a signature from the issuing certificate authority's key.
	pub fn signed_by(
		&self,
		issuer: &Issuer<'_, impl SigningKey>,
	) -> Result<CertificateRevocationList, Error> {
		if self.next_update.le(&self.this_update) {
			return Err(Error::InvalidCrlNextUpdate);
		}

		if !issuer.key_usages.is_empty() && !issuer.key_usages.contains(&KeyUsagePurpose::CrlSign) {
			return Err(Error::IssuerNotCrlSigner);
		}

		Ok(CertificateRevocationList {
			der: self.serialize_der(issuer)?.into(),
		})
	}

	fn serialize_der(&self, issuer: &Issuer<'_, impl SigningKey>) -> Result<Vec<u8>, Error> {
		let extensions = self.extensions(issuer)?;
		sign_der(&issuer.signing_key, |writer| {
			// Write CRL version.
			// RFC 5280 §5.1.2.1:
			//   This optional field describes the version of the encoded CRL.  When
			//   extensions are used, as required by this profile, this field MUST be
			//   present and MUST specify version 2 (the integer value is 1).
			// RFC 5280 §5.2:
			//   Conforming CRL issuers are REQUIRED to include the authority key
			//   identifier (Section 5.2.1) and the CRL number (Section 5.2.3)
			//   extensions in all CRLs issued.
			writer.next().write_u8(1);

			// Write algorithm identifier.
			// RFC 5280 §5.1.2.2:
			//   This field MUST contain the same algorithm identifier as the
			//   signatureAlgorithm field in the sequence CertificateList
			issuer
				.signing_key
				.algorithm()
				.write_alg_ident(writer.next());

			// Write issuer.
			// RFC 5280 §5.1.2.3:
			//   The issuer field MUST contain a non-empty X.500 distinguished name (DN).
			write_distinguished_name(writer.next(), issuer.distinguished_name.as_ref());

			// Write thisUpdate date.
			// RFC 5280 §5.1.2.4:
			//    This field indicates the issue date of this CRL.  thisUpdate may be
			//    encoded as UTCTime or GeneralizedTime.
			write_dt_utc_or_generalized(writer.next(), self.this_update);

			// Write nextUpdate date.
			// While OPTIONAL in the ASN.1 module, RFC 5280 §5.1.2.5 says:
			//   Conforming CRL issuers MUST include the nextUpdate field in all CRLs.
			write_dt_utc_or_generalized(writer.next(), self.next_update);

			// Write revokedCertificates.
			// RFC 5280 §5.1.2.6:
			//   When there are no revoked certificates, the revoked certificates list
			//   MUST be absent
			if !self.revoked_certs.is_empty() {
				writer.next().write_sequence(|writer| {
					for revoked_cert in &self.revoked_certs {
						revoked_cert.write_der(writer.next())?;
					}
					Ok::<(), Error>(())
				})?;
			}

			// Write crlExtensions.
			// RFC 5280 §5.1.2.7:
			//   This field may only appear if the version is 2 (Section 5.1.2.1).  If
			//   present, this field is a sequence of one or more CRL extensions.
			// The field is elided entirely when the built collection is empty.
			extensions.write_crl_der(writer.next());

			Ok(())
		})
	}

	/// Returns the X.509 extensions described by these CRL parameters.
	///
	/// Returns an [`Error`] if the described extensions are invalid.
	fn extensions(&self, issuer: &Issuer<'_, impl SigningKey>) -> Result<Extensions<'_>, Error> {
		let mut exts = Extensions::default();

		// RFC 5280 §5.2:
		//   Conforming CRL issuers are REQUIRED to include the authority key
		//   identifier (Section 5.2.1) and the CRL number (Section 5.2.3)
		//   extensions in all CRLs issued.
		exts.push(AuthorityKeyIdentifier(
			self.key_identifier_method
				.derive(issuer.signing_key.subject_public_key_info()),
		))?;
		exts.push(CrlNumber::from(&self.crl_number))?;

		exts.push_if_some(self.issuing_distribution_point.as_ref())?;

		Ok(exts)
	}
}

/// An X.509v3 CRL number extension according to [RFC 5280 §5.2.3].
///
/// [RFC 5280 §5.2.3]: <https://www.rfc-editor.org/rfc/rfc5280#section-5.2.3>
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CrlNumber<'params>(&'params SerialNumber);

impl<'params> From<&'params SerialNumber> for CrlNumber<'params> {
	fn from(number: &'params SerialNumber) -> Self {
		Self(number)
	}
}

impl StaticExtension for CrlNumber<'_> {
	fn write_value(&self, writer: DERWriter) {
		// CRLNumber ::= INTEGER (0..MAX)
		writer.write_bigint_bytes(self.0.as_ref(), true);
	}

	// RFC 5280 §5.2.3: "CRL issuers conforming to this profile MUST include this
	// extension in all CRLs and MUST mark this extension as non-critical."
	const CRITICALITY: Criticality = Criticality::NonCritical;

	const OID: &'static [u64] = oid::CRL_NUMBER;
}

/// A certificate revocation list (CRL) issuing distribution point, to be included in a CRL's
/// [issuing distribution point extension](https://datatracker.ietf.org/doc/html/rfc5280#section-5.2.5).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrlIssuingDistributionPoint {
	/// The CRL's distribution point, containing a sequence of URIs the CRL can be retrieved from.
	pub distribution_point: CrlDistributionPoint,
	/// An optional description of the CRL's scope. If omitted, the CRL may contain
	/// both user certs and CA certs.
	pub scope: Option<CrlScope>,
}

impl CrlIssuingDistributionPoint {
	/// Construct a new `CrlIssuingDistributionPoint` with the given distribution point.
	pub fn new(distribution_point: CrlDistributionPoint) -> Self {
		Self {
			distribution_point,
			scope: None,
		}
	}
}

// An X.509v3 issuing distribution point extension according to RFC 5280 §5.2.5
// (<https://www.rfc-editor.org/rfc/rfc5280#section-5.2.5>).
impl StaticExtension for CrlIssuingDistributionPoint {
	fn write_value(&self, writer: DERWriter) {
		// IssuingDistributionPoint SEQUENCE
		writer.write_sequence(|writer| {
			// distributionPoint [0] DistributionPointName OPTIONAL
			self.distribution_point.write_name(writer.next());

			// -- at most one of onlyContainsUserCerts, onlyContainsCACerts,
			// -- and onlyContainsAttributeCerts may be set to TRUE.
			if let Some(scope) = self.scope {
				let tag = match scope {
					// onlyContainsUserCerts [1] BOOLEAN DEFAULT FALSE,
					CrlScope::UserCertsOnly => Tag::context(1),
					// onlyContainsCACerts [2] BOOLEAN DEFAULT FALSE,
					CrlScope::CaCertsOnly => Tag::context(2),
				};
				writer.next().write_tagged_implicit(tag, |writer| {
					writer.write_bool(true);
				});
			}
		});
	}

	// RFC 5280 §5.2.5: "Although the extension is critical, conforming
	// implementations are not required to support this extension."
	const CRITICALITY: Criticality = Criticality::Critical;

	const OID: &'static [u64] = oid::CRL_ISSUING_DISTRIBUTION_POINT;
}

/// Describes the scope of a CRL for an issuing distribution point extension.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum CrlScope {
	/// The CRL contains only end-entity user certificates.
	UserCertsOnly,
	/// The CRL contains only CA certificates.
	CaCertsOnly,
}

/// An X.509v3 CRL invalidity date entry extension according to [RFC 5280 §5.3.2].
///
/// [RFC 5280 §5.3.2]: <https://www.rfc-editor.org/rfc/rfc5280#section-5.3.2>
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InvalidityDate(OffsetDateTime);

impl StaticExtension for InvalidityDate {
	fn write_value(&self, writer: DERWriter) {
		// RFC 5280 §5.3.2: InvalidityDate ::= GeneralizedTime. Unlike the Time
		// CHOICE used elsewhere, dates in the UTCTime range (1950-2049) must still
		// be encoded as GeneralizedTime.
		writer.write_generalized_time(&dt_to_generalized(self.0));
	}

	// RFC 5280 §5.3.2: "The invalidity date is a non-critical CRL entry extension".
	const CRITICALITY: Criticality = Criticality::NonCritical;

	const OID: &'static [u64] = oid::CRL_INVALIDITY_DATE;
}

/// Parameters used for describing a revoked certificate included in a [`CertificateRevocationList`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedCertParams {
	/// Serial number identifying the revoked certificate.
	pub serial_number: SerialNumber,
	/// The date at which the CA processed the revocation.
	pub revocation_time: OffsetDateTime,
	/// An optional reason code identifying why the certificate was revoked.
	pub reason_code: Option<RevocationReason>,
	/// An optional field describing the date on which it was known or suspected that the
	/// private key was compromised or the certificate otherwise became invalid. This date
	/// may be earlier than the [`RevokedCertParams::revocation_time`].
	pub invalidity_date: Option<OffsetDateTime>,
}

impl RevokedCertParams {
	/// Construct a new `RevokedCertParams` with the given serial number and revocation time.
	pub fn new(serial_number: SerialNumber, revocation_time: OffsetDateTime) -> Self {
		Self {
			serial_number,
			revocation_time,
			reason_code: None,
			invalidity_date: None,
		}
	}

	fn write_der(&self, writer: DERWriter) -> Result<(), Error> {
		writer.write_sequence(|writer| {
			// Write serial number.
			// RFC 5280 §4.1.2.2:
			//    Certificate users MUST be able to handle serialNumber values up to 20 octets.
			//    Conforming CAs MUST NOT use serialNumber values longer than 20 octets.
			//
			//    Note: Non-conforming CAs may issue certificates with serial numbers
			//    that are negative or zero.  Certificate users SHOULD be prepared to
			//    gracefully handle such certificates.
			writer
				.next()
				.write_bigint_bytes(self.serial_number.as_ref(), true);

			// Write revocation date.
			write_dt_utc_or_generalized(writer.next(), self.revocation_time);

			// Write crlEntryExtensions.
			// RFC 5280 §5.3:
			//   Support for the CRL entry extensions defined in this specification is
			//   optional for conforming CRL issuers and applications.  However, CRL
			//   issuers SHOULD include reason codes (Section 5.3.1) and invalidity
			//   dates (Section 5.3.2) whenever this information is available.
			// The field is elided entirely when the built collection is empty.
			let mut exts = Extensions::default();
			exts.push_if_some(
				self.reason_code
					.filter(|reason| *reason != RevocationReason::Unspecified),
			)?;
			exts.push_if_some(self.invalidity_date.map(InvalidityDate))?;
			exts.write_der(writer.next());

			Ok(())
		})
	}
}

#[cfg(all(test, feature = "crypto", feature = "x509-parser"))]
mod tests {
	use x509_parser::num_bigint::BigUint;
	use x509_parser::{oid_registry, parse_x509_crl};

	use super::*;
	use crate::{date_time_ymd, BasicConstraints, CertificateParams, KeyPair, PathLenConstraint};

	#[test]
	fn test_unspecified_reason_code_not_written() {
		let crl = test_crl(RevokedCertParams {
			serial_number: SerialNumber::from(9999u64),
			revocation_time: date_time_ymd(2025, 5, 1),
			reason_code: Some(RevocationReason::Unspecified),
			invalidity_date: Some(date_time_ymd(2025, 4, 1)),
		});

		let (_rem, parsed) = parse_x509_crl(crl.der()).unwrap();
		let revoked = parsed.iter_revoked_certificates().next().unwrap();
		// RFC 5280 §5.3.1: "The reason code CRL entry extension SHOULD be
		// absent instead of using the unspecified (0) reasonCode value."
		assert!(revoked
			.extensions()
			.iter()
			.all(|ext| ext.oid != oid_registry::OID_X509_EXT_REASON_CODE));
	}

	#[test]
	fn test_invalidity_date_generalized_time() {
		let crl = test_crl(RevokedCertParams {
			serial_number: SerialNumber::from(9999u64),
			revocation_time: date_time_ymd(2025, 5, 1),
			reason_code: None,
			invalidity_date: Some(date_time_ymd(2025, 4, 1)),
		});

		let (_rem, parsed) = parse_x509_crl(crl.der()).unwrap();
		let revoked = parsed.iter_revoked_certificates().next().unwrap();
		assert_eq!(revoked.user_certificate, BigUint::from(9999u64));

		let invalidity_date = revoked
			.extensions()
			.iter()
			.find(|ext| ext.oid == oid_registry::OID_X509_EXT_INVALIDITY_DATE)
			.unwrap();
		// RFC 5280 §5.3.2: InvalidityDate ::= GeneralizedTime. Unlike the Time
		// CHOICE used elsewhere, dates in the UTCTime range (1950-2049) must
		// still be encoded as GeneralizedTime.
		assert_eq!(invalidity_date.value, b"\x18\x0f20250401000000Z");
	}

	fn test_crl(revoked_cert: RevokedCertParams) -> CertificateRevocationList {
		CertificateRevocationListParams {
			this_update: date_time_ymd(2025, 5, 1),
			next_update: date_time_ymd(2026, 5, 1),
			crl_number: SerialNumber::from(1234u64),
			issuing_distribution_point: None,
			revoked_certs: vec![revoked_cert],
			key_identifier_method: KeyIdMethod::Sha256,
		}
		.signed_by(&test_issuer())
		.unwrap()
	}

	fn test_issuer() -> Issuer<'static, KeyPair> {
		let mut issuer_params =
			CertificateParams::new(vec!["crl.issuer.example.com".to_string()]).unwrap();
		issuer_params.serial_number = Some(SerialNumber::from(9999u64));
		issuer_params.basic_constraints =
			Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
		issuer_params.key_usages = vec![
			KeyUsagePurpose::KeyCertSign,
			KeyUsagePurpose::DigitalSignature,
			KeyUsagePurpose::CrlSign,
		];
		Issuer::new(issuer_params, KeyPair::generate().unwrap().0)
	}
}
