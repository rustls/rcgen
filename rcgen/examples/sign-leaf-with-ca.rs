use rcgen::DnValue::PrintableString;
use rcgen::{
	BasicConstraints, Certificate, CertificateParams, CryptoProvider, DnType,
	ExtendedKeyUsagePurpose, Issuer, KeyUsagePurpose, PathLenConstraint, SigningKey,
	ECDSA_P384_SHA384,
};
use time::{Duration, OffsetDateTime};

/// Example demonstrating signing end-entity certificate with ca
fn main() {
	let provider = rcgen::crypto::aws_lc_rs::default_provider();
	let (ca, issuer) = new_ca(provider);
	let end_entity = new_end_entity(&issuer, provider);

	let end_entity_pem = end_entity.pem();
	println!("directly signed end-entity certificate: {end_entity_pem}");

	let ca_cert_pem = ca.pem();
	println!("ca certificate: {ca_cert_pem}");
}

fn new_ca(
	provider: &dyn CryptoProvider,
) -> (
	Certificate,
	Issuer<'static, Box<dyn SigningKey + Send + Sync>>,
) {
	let mut params =
		CertificateParams::new(Vec::default()).expect("empty subject alt name can't produce error");
	let (yesterday, tomorrow) = validity_period();
	params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	params.distinguished_name.push(
		DnType::CountryName,
		PrintableString("BR".try_into().unwrap()),
	);
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params.key_usages.push(KeyUsagePurpose::DigitalSignature);
	params.key_usages.push(KeyUsagePurpose::KeyCertSign);
	params.key_usages.push(KeyUsagePurpose::CrlSign);

	params.not_before = yesterday;
	params.not_after = tomorrow;

	let (key_pair, _) = provider.generate(&ECDSA_P384_SHA384, None).unwrap();
	let cert = params.self_signed(&key_pair, provider).unwrap();
	(cert, Issuer::new(params, key_pair))
}

fn new_end_entity(
	issuer: &Issuer<'static, Box<dyn SigningKey + Send + Sync>>,
	provider: &dyn CryptoProvider,
) -> Certificate {
	let name = "entity.other.host";
	let mut params = CertificateParams::new(vec![name.into()]).expect("we know the name is valid");
	let (yesterday, tomorrow) = validity_period();
	params.distinguished_name.push(DnType::CommonName, name);
	params.use_authority_key_identifier_extension = true;
	params.key_usages.push(KeyUsagePurpose::DigitalSignature);
	params
		.extended_key_usages
		.push(ExtendedKeyUsagePurpose::ServerAuth);
	params.not_before = yesterday;
	params.not_after = tomorrow;

	let (key_pair, _) = provider.generate(&ECDSA_P384_SHA384, None).unwrap();
	params.signed_by(&key_pair, issuer, provider).unwrap()
}

fn validity_period() -> (OffsetDateTime, OffsetDateTime) {
	let day = Duration::new(86400, 0);
	let yesterday = OffsetDateTime::now_utc().checked_sub(day).unwrap();
	let tomorrow = OffsetDateTime::now_utc().checked_add(day).unwrap();
	(yesterday, tomorrow)
}
