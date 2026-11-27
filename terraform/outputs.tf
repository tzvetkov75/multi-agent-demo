output "cloud_run_service_uri" {
  description = "URI of the deployed CloudFortress Tabletop Cloud Run v2 service."
  value       = google_cloud_run_v2_service.agent_service.uri
}

output "runtime_service_account_email" {
  description = "Dedicated least-privilege runtime service account email."
  value       = google_service_account.agent_runtime_sa.email
}

output "firestore_database_name" {
  description = "Persistent Firestore Native database provisioned for session state."
  value       = google_firestore_database.session_store.name
}

output "dlp_deidentify_template_name" {
  description = "Cloud DLP De-identification template resource name."
  value       = google_data_loss_prevention_deidentify_template.pii_redaction_template.name
}

output "wif_provider_name" {
  description = "Workload Identity Federation provider path for GitHub Actions OIDC."
  value       = google_iam_workload_identity_pool_provider.github_provider.name
}
