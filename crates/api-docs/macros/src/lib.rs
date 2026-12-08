//! Collect utoipa operations from inherent Laravel resource methods.

use proc_macro::TokenStream;
use quote::quote;
use syn::{Ident, ImplItem, ItemImpl, parse_macro_input};

/// Lifts each method's `#[utoipa::path]` into a sibling module with the given name.
///
/// Utoipa emits types and trait implementations at the attribute's location,
/// so its path macro needs module scope. The original resource methods keep
/// their signatures and Rustdoc for Laravel's routing and URL generation.
#[proc_macro_attribute]
pub fn documented(attr: TokenStream, item: TokenStream) -> TokenStream {
    let module = parse_macro_input!(attr as Ident);
    let mut resource = parse_macro_input!(item as ItemImpl);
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
        let docs = method.attrs.iter().filter(|attr| attr.path().is_ident("doc"));
        let name = &method.sig.ident;
        operations.push(quote! {
            #(#docs)*
            #path
            #[allow(dead_code, reason = "utoipa reads this signature to generate the operation type")]
            fn #name() {}
        });
    }
    quote! {
        #resource
        #[doc(hidden)]
        pub(crate) mod #module {
            #[allow(unused_imports, reason = "operation schemas resolve in the handler's scope")]
            use super::*;
            #(#operations)*
        }
    }
    .into()
}
