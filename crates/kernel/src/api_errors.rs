//! JSON error bodies for the `OpenAPI` reference.

use laravel::validation::InvalidInput;
use serde::Serialize;
use utoipa::ToSchema;

/// A failure without field-level validation messages.
#[derive(Debug, Serialize, ToSchema)]
#[schema(description = "Use the HTTP status to decide how to handle the error. The message can vary.")]
pub struct ApiError {
    /// A description of the failure.
    message: &'static str,
}

impl ApiError {
    /// Missing or invalid credentials.
    pub const UNAUTHORIZED: Self = Self {
        message: "Unauthorized",
    };

    /// A request rejected with a plain 403.
    pub const FORBIDDEN: Self = Self { message: "Forbidden" };

    /// A permission check denied by a policy.
    pub const PERMISSION_DENIED: Self = Self {
        message: "This action is unauthorized.",
    };

    /// A resource that is missing or unavailable to the caller.
    pub const NOT_FOUND: Self = Self { message: "Not Found" };

    /// A conflict with the current state of the resource.
    pub const CONFLICT: Self = Self { message: "Conflict" };

    /// A request rejected by a rate limit.
    pub const TOO_MANY_REQUESTS: Self = Self {
        message: "Too Many Requests",
    };
}

/// The API's validation response, including Laravel's summary of the field errors.
#[derive(Debug, Serialize, ToSchema)]
#[schema(description = "Use `errors` to show each message next to the field that needs correcting.")]
pub struct ValidationErrors {
    /// The first validation message and a count of any additional errors.
    message: String,

    /// Lists of messages keyed by field name.
    #[schema(value_type = std::collections::BTreeMap<String, Vec<String>>)]
    errors: InvalidInput,
}

impl ValidationErrors {
    /// Uses the same field messages and summary format as a failed request.
    pub fn example(field: &str, message: &str) -> Self {
        let errors = InvalidInput::new().with(field, message);
        Self {
            message: errors.to_string(),
            errors,
        }
    }
}
