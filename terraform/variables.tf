variable "project_id" {
  description = "Google Cloud Project ID where CloudFortress Tabletop resources are provisioned."
  type        = string
}

variable "region" {
  description = "Primary Google Cloud region for Cloud Run, Firestore, and Vertex AI."
  type        = string
  default     = "us-central1"
}

variable "agent_service_name" {
  description = "Service name prefix for Cloud Run, Service Account, and Firestore."
  type        = string
  default     = "cloudfortress-tabletop"
}

variable "container_image" {
  description = "Immutable container image URI (pinned by SHA256 digest in production)."
  type        = string
  default     = "us-central1-docker.pkg.dev/example-project/cloudfortress/cloudfortress-tabletop@sha256:0000000000000000000000000000000000000000000000000000000000000000"
}

variable "github_repository" {
  description = "GitHub repository in 'owner/repo' format authorized for OIDC Workload Identity Federation."
  type        = string
  default     = "tzvetkov75/multi-agent-demo"
}
