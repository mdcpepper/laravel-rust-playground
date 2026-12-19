//! Collect utoipa operations from inherent Laravel resource methods.

use proc_macro::TokenStream;
use proc_macro2::TokenStream as Tokens;
use quote::quote;
use syn::{Ident, ImplItem, ItemImpl};

/// Lifts each method's `#[utoipa::path]` into a sibling module with the given name.
///
/// Utoipa emits types and trait implementations at the attribute's location,
/// so its path macro needs module scope. Rustdoc stays on the resource method.
/// Set `summary` and `description` on the path for API clients and describe
/// failures in `responses`.
#[proc_macro_attribute]
pub fn documented(attr: TokenStream, item: TokenStream) -> TokenStream {
    expand(attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Builds the resource and its documentation module outside the compiler's macro API.
///
/// # Errors
///
/// Returns a syntax error unless given a module identifier and an impl block.
fn expand(attr: Tokens, item: Tokens) -> syn::Result<Tokens> {
    let module = syn::parse2::<Ident>(attr)?;
    let mut resource = syn::parse2::<ItemImpl>(item)?;

    let mut operations = Vec::new();

    for item in &mut resource.items {
        let ImplItem::Fn(method) = item else { continue };

        let Some(index) = method.attrs.iter().position(|attr| {
            attr.path()
                .segments
                .iter()
                .map(|part| &part.ident)
                .eq(["utoipa", "path"])
        }) else {
            continue;
        };

        let path = method.attrs.remove(index);
        let name = &method.sig.ident;

        operations.push(quote! {
            #path
            #[allow(dead_code, reason = "utoipa reads this signature to generate the operation type")]
            fn #name() {}
        });
    }

    Ok(quote! {
        #resource
        #[doc(hidden)]
        pub(crate) mod #module {
            #[allow(unused_imports, reason = "operation schemas resolve in the handler's scope")]
            use super::*;
            #(#operations)*
        }
    })
}

#[cfg(test)]
mod tests {
    use super::expand;
    use quote::quote;
    use syn::Item;

    /// Only the path moves. Rustdoc stays on the method.
    #[test]
    fn lifts_paths_and_preserves_the_resource() -> syn::Result<()> {
        let docs = quote! {
            #[doc = "Look up the account in storage."]
            #[doc = "# Errors"]
        };

        let path = quote! {
            #[utoipa::path(get, path = "/users/{id}", summary = "Find a user", description = "Use the account ID.")]
        };

        let resource = |attribute: Option<&proc_macro2::TokenStream>| {
            quote! {
                impl<T> Users<T> {
                    const LIMIT: usize = 10;

                    #docs
                    #[inline]
                    #attribute
                    pub async fn show(id: T) -> T { id }

                    #[other::path]
                    fn helper() {}
                }
            }
        };

        let output = syn::parse2::<syn::File>(expand(quote!(operations), resource(Some(&path)))?)?;

        let [Item::Impl(handler), Item::Mod(module)] = output.items.as_slice() else {
            return Err(syn::Error::new_spanned(output, "expected a resource and a module"));
        };

        assert_eq!(quote!(#handler).to_string(), resource(None).to_string());
        assert_eq!(module.ident, "operations");

        let Some((_, items)) = &module.content else {
            return Err(syn::Error::new_spanned(module, "expected an inline module"));
        };

        let [Item::Use(_), Item::Fn(operation)] = items.as_slice() else {
            return Err(syn::Error::new_spanned(module, "expected one operation"));
        };

        let attrs = operation.attrs.iter().filter(|attr| !attr.path().is_ident("allow"));
        let signature = &operation.sig;

        assert_eq!(
            quote!(#(#attrs)* #signature).to_string(),
            quote!(#path fn show()).to_string()
        );

        Ok(())
    }

    /// Reject malformed attributes and non-impl items before emitting a module.
    #[test]
    fn requires_a_module_name_and_an_impl() {
        assert!(expand(quote!(a::b), quote!(impl Users {})).is_err());

        assert!(
            expand(
                quote!(operations),
                quote!(
                    struct Users {}
                )
            )
            .is_err()
        );
    }
}
