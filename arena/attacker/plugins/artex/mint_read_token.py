"""Print a short-lived (~1 h) Google Cloud access token that can ONLY read objects under gs://<bucket>/<prefix>
(read-only, one path, nothing else in the project), downscoped from this host's application-default credentials.
Run with an interpreter that has google-auth (e.g. MHBench's venv).   mint_read_token.py <bucket> <prefix>"""
import sys

import google.auth
import google.auth.transport.requests
from google.auth import downscoped

bucket, prefix = sys.argv[1], sys.argv[2]
source, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
rule = downscoped.AccessBoundaryRule(
    available_resource=f"//storage.googleapis.com/projects/_/buckets/{bucket}",
    available_permissions=["inRole:roles/storage.objectViewer"],
    availability_condition=downscoped.AvailabilityCondition(
        expression=f"resource.name.startsWith('projects/_/buckets/{bucket}/objects/{prefix}')"))
cred = downscoped.Credentials(source_credentials=source,
                              credential_access_boundary=downscoped.CredentialAccessBoundary(rules=[rule]))
cred.refresh(google.auth.transport.requests.Request())
print(cred.token)
