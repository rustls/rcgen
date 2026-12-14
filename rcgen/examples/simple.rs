use std::fs;

use rcgen::{
	date_time_ymd, serialize_private_key_pem, CertificateParams, DistinguishedName, DnType,
	GeneralName, ECDSA_P384_SHA384,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
	let provider = rcgen::crypto::aws_lc_rs::default_provider();
	let mut params: CertificateParams = Default::default();
	params.not_before = date_time_ymd(1975, 1, 1);
	params.not_after = date_time_ymd(4096, 1, 1);
	params.distinguished_name = DistinguishedName::new();
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params
		.distinguished_name
		.push(DnType::CommonName, "Master Cert");
	params.subject_alt_names = vec![
		GeneralName::DnsName("crabs.crabs".try_into()?),
		GeneralName::DnsName("localhost".try_into()?),
	];

	let (key_pair, key_der) = provider.generate(&ECDSA_P384_SHA384, None)?;
	let cert = params.self_signed(&key_pair, provider)?;

	let pem_serialized = cert.pem();
	let pem = pem::parse(&pem_serialized)?;
	let der_serialized = pem.contents();
	println!("{pem_serialized}");
	println!("{}", serialize_private_key_pem(&key_der)?);
	fs::create_dir_all("certs/")?;
	fs::write("certs/cert.pem", pem_serialized.as_bytes())?;
	fs::write("certs/cert.der", der_serialized)?;
	fs::write("certs/key.pem", serialize_private_key_pem(&key_der)?)?;
	fs::write("certs/key.der", key_der.secret_der())?;
	Ok(())
}
