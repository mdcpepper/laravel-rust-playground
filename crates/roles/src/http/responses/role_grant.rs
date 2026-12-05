//! HTTP response for a newly created or existing role assignment.

use laravel::http::{IntoResponse, Json, Response, StatusCode};

use crate::{RoleGrantData, http::resources::UserRoleResource};

/// Returns the assignment with HTTP 201 on creation and 200 on repeat grants.
#[derive(Debug)]
pub(crate) struct RoleGrantResponse {
    /// Whether the assignment was created or already existed.
    status: StatusCode,

    /// The assignment represented in the JSON body.
    assignment: UserRoleResource,
}

impl From<RoleGrantData> for RoleGrantResponse {
    fn from(grant: RoleGrantData) -> Self {
        let status = if grant.created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };

        Self {
            status,
            assignment: grant.into(),
        }
    }
}

impl IntoResponse for RoleGrantResponse {
    fn into_response(self) -> Response {
        (self.status, Json(self.assignment)).into_response()
    }
}
