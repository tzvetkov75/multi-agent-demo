# CloudFortress Tabletop — Hardened Google Cloud Infrastructure as Code (Terraform)
# Provisions APIs, Least-Privilege IAM, Secret Manager, Firestore, GCS, Cloud DLP,
# Artifact Registry, Cloud Run v2, and Keyless GitHub OIDC Workload Identity Federation.

# 1. Enable Required Google Cloud APIs
resource "google_project_service" "required_apis" {
  for_each = toset([
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudtrace.googleapis.com",
    "discoveryengine.googleapis.com",
    "dlp.googleapis.com",
    "firestore.googleapis.com",
    "iamcredentials.googleapis.com",
    "logging.googleapis.com",
    "modelarmor.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
  ])

  project            = var.project_id
  service            = each.key
  disable_on_destroy = false
}

# 2. Dedicated Least-Privilege Runtime Service Account
resource "google_service_account" "agent_runtime_sa" {
  account_id   = "${var.agent_service_name}-sa"
  display_name = "CloudFortress Tabletop ADK Runtime Service Account"
  description  = "Least-privilege workload identity for CloudFortress multi-agent Cloud Run service."
}

resource "google_project_iam_member" "agent_runtime_roles" {
  for_each = toset([
    "roles/aiplatform.user",
    "roles/cloudtrace.agent",
    "roles/datastore.user",
    "roles/discoveryengine.viewer",
    "roles/dlp.user",
    "roles/logging.logWriter",
  ])

  project = var.project_id
  role    = each.key
  member  = "serviceAccount:${google_service_account.agent_runtime_sa.email}"
}

# 3. Google Cloud Secret Manager (Per-Secret Least-Privilege Bindings — Zero Hardcoded Keys)
resource "google_secret_manager_secret" "findings_webhook_secret" {
  secret_id = "SECURITY_FINDINGS_WEBHOOK_SECRET"

  replication {
    auto {}
  }

  depends_on = [google_project_service.required_apis]
}

resource "google_secret_manager_secret" "api_signing_secret" {
  secret_id = "FORTRESS_API_SIGNING_SECRET"

  replication {
    auto {}
  }

  depends_on = [google_project_service.required_apis]
}

resource "google_secret_manager_secret_iam_member" "findings_secret_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.findings_webhook_secret.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.agent_runtime_sa.email}"
}

resource "google_secret_manager_secret_iam_member" "signing_secret_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.api_signing_secret.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.agent_runtime_sa.email}"
}

# 4. Persistent Session Store (Firestore Native) & Hardened Staging GCS Bucket
resource "google_firestore_database" "session_store" {
  project     = var.project_id
  name        = "${var.agent_service_name}-sessions"
  location_id = var.region
  type        = "FIRESTORE_NATIVE"

  depends_on = [google_project_service.required_apis]
}

resource "google_storage_bucket" "agent_artifacts" {
  name                        = "${var.project_id}-${var.agent_service_name}-artifacts"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = true
  }

  depends_on = [google_project_service.required_apis]
}

# 5. Artifact Registry Repository for Immutable Signed Container Images
resource "google_artifact_registry_repository" "agent_images" {
  location      = var.region
  repository_id = var.agent_service_name
  description   = "Container registry for CloudFortress Tabletop multi-agent images."
  format        = "DOCKER"

  depends_on = [google_project_service.required_apis]
}

# 6. Google Cloud Sensitive Data Protection (DLP) De-Identification Template
resource "google_data_loss_prevention_deidentify_template" "pii_redaction_template" {
  parent       = "projects/${var.project_id}/locations/global"
  display_name = "CloudFortress Tabletop PII Redaction Template"
  description  = "Scrubs emails, SSNs, phones, credit cards, and IP addresses prior to logging and memory persistence."

  deidentify_config {
    info_type_transformations {
      transformations {
        info_types {
          name = "EMAIL_ADDRESS"
        }
        info_types {
          name = "PHONE_NUMBER"
        }
        info_types {
          name = "US_SOCIAL_SECURITY_NUMBER"
        }
        info_types {
          name = "CREDIT_CARD_NUMBER"
        }
        info_types {
          name = "IP_ADDRESS"
        }
        primitive_transformation {
          replace_with_info_type_config {}
        }
      }
    }
  }

  depends_on = [google_project_service.required_apis]
}

# 7. Hardened Cloud Run v2 Service with Secret Manager Injection & Internal LB Ingress
resource "google_cloud_run_v2_service" "agent_service" {
  name     = var.agent_service_name
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"

  template {
    service_account = google_service_account.agent_runtime_sa.email

    scaling {
      min_instance_count = 0
      max_instance_count = 10
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "2"
          memory = "2Gi"
        }
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "GOOGLE_CLOUD_LOCATION"
        value = var.region
      }
      env {
        name  = "GOOGLE_GENAI_USE_VERTEXAI"
        value = "TRUE"
      }
      env {
        name  = "ENABLE_GCP_SECRET_MANAGER"
        value = "true"
      }
      env {
        name  = "ENABLE_CLOUD_DLP"
        value = "true"
      }
      env {
        name  = "ENABLE_CLOUD_TRACE_EXPORT"
        value = "true"
      }
      env {
        name  = "ENABLE_CLOUD_LOGGING"
        value = "true"
      }
      env {
        name  = "ENABLE_MODEL_ARMOR"
        value = "true"
      }
      env {
        name = "SECURITY_FINDINGS_WEBHOOK_SECRET"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.findings_webhook_secret.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "FORTRESS_API_SIGNING_SECRET"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.api_signing_secret.secret_id
            version = "latest"
          }
        }
      }

      liveness_probe {
        http_get {
          path = "/healthz"
        }
      }
    }
  }

  depends_on = [
    google_project_service.required_apis,
    google_firestore_database.session_store,
    google_secret_manager_secret_iam_member.findings_secret_accessor,
    google_secret_manager_secret_iam_member.signing_secret_accessor,
  ]
}

# 8. Keyless GitHub Actions OIDC Workload Identity Federation (Zero Static Keys)
resource "google_iam_workload_identity_pool" "github_actions_pool" {
  workload_identity_pool_id = "github-actions-wif-pool"
  display_name              = "GitHub Actions OIDC Pool"
  description               = "Federated identity pool restricted to the CloudFortress GitHub repository."

  depends_on = [google_project_service.required_apis]
}

resource "google_iam_workload_identity_pool_provider" "github_provider" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github_actions_pool.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc-provider"
  display_name                       = "GitHub OIDC Provider"

  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.actor"      = "assertion.actor"
    "attribute.repository" = "assertion.repository"
  }

  attribute_condition = "assertion.repository == '${var.github_repository}'"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}
