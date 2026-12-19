# Accounts, tenancy and roles

## Language

An **account** is a person's global sign-in identity. Registration creates an account without granting access to any organisation.

A **tenant** is an independent organisation. Its ULID identifies it even when several organisations have the same display name.

A **tenancy** is one period of access linking an account to a tenant. An account can have one current tenancy per tenant, including a tenancy without roles. Leaving ends that period. Rejoining creates a new tenancy with a fresh ULID.

**Membership** is reserved for a future concept. Use *tenancy* for account access to an organisation.

**List users** means to view a page of user accounts. An account can list users when one of its assigned roles grants that permission.
