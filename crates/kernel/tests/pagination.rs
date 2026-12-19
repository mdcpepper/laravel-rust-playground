//! Pagination through the public kernel API.

use kernel::pagination::{Page, PageOptions, PageSchema};
use laravel::stream::{TryStreamExt, iter};
use utoipa::OpenApi;

/// A public item available only through the listing.
#[derive(serde::Serialize, utoipa::ToSchema)]
struct Book {
    /// Public title.
    title: &'static str,
}

/// A standalone listing supplies its own item schema and the shared links.
#[test]
fn describes_the_resources_of_a_standalone_page() -> serde_json::Result<()> {
    /// Public document for the listing.
    #[derive(OpenApi)]
    #[openapi(components(schemas(PageSchema<Book>)))]
    struct Library;

    let document = serde_json::to_value(Library::openapi())?;
    let schemas = &document["components"]["schemas"];
    let fields = &schemas["PageSchema_Book"]["properties"];
    assert_eq!(fields["data"]["items"]["properties"]["title"]["type"], "string");
    assert_eq!(fields["links"]["items"]["$ref"], "#/components/schemas/PageLink");
    assert_eq!(schemas["PageLink"]["properties"]["label"]["type"], "string");
    Ok(())
}

/// A listing can expose a different item type without losing its page metadata.
#[tokio::test]
async fn maps_rows_to_public_resources() -> laravel::Result<()> {
    let page = Page::paginate_with(PageOptions::from(2).per_page(2), 3, |_, _| {
        iter([Ok(("title", "private notes"))])
    });
    let response = page.into_json(|(title, _)| Book { title }).await?;

    let json = serde_json::to_value(response.0)?;
    assert_eq!(json["data"], serde_json::json!([{"title": "title"}]));
    assert_eq!(json["current_page"], 2);
    assert_eq!(json["per_page"], 2);
    assert_eq!(json["total"], 3);
    assert_eq!(json["next_page_url"], serde_json::Value::Null);
    assert!(json["prev_page_url"].is_string(), "missing link to page one");
    Ok(())
}

/// The default page size determines both the query window and the response metadata.
#[tokio::test]
async fn streams_the_default_page() -> laravel::Result<()> {
    let page = Page::paginate(2, 16, |limit, offset| {
        assert_eq!((limit, offset), (15, 15));
        iter([Ok(16)])
    });
    let response = page.into_json(|row| row).await?;
    let json = serde_json::to_value(response.0)?;
    assert_eq!(json["per_page"], 15);
    assert_eq!(json["from"], 16);
    Ok(())
}

/// A listing can choose a smaller window without changing the shared default.
#[tokio::test]
async fn page_size_overrides_are_local_to_the_listing() -> laravel::Result<()> {
    let small = Page::from_items_with(PageOptions::from(2).per_page(2), 1..17_usize);
    let standard = Page::from_items(2, 1..17_usize);

    assert_eq!(small.try_collect::<Vec<_>>().await?, [3, 4]);
    assert_eq!(standard.per_page(), 15);
    assert_eq!(standard.try_collect::<Vec<_>>().await?, [16]);
    Ok(())
}

/// A zero override still advances by one item per page.
#[tokio::test]
async fn clamps_a_zero_page_size() -> laravel::Result<()> {
    let page = Page::from_items_with(PageOptions::from(2).per_page(0), 1..4_usize);
    assert_eq!(page.per_page(), 1);
    assert_eq!(page.try_collect::<Vec<_>>().await?, [2]);
    Ok(())
}

/// Paging a borrowed iterator leaves later items available to its owner.
#[tokio::test]
async fn pages_an_in_memory_collection_without_draining_it() -> laravel::Result<()> {
    let mut items = 1..8_usize;
    let page = Page::from_items_with(PageOptions::from(2).per_page(3), items.by_ref());
    assert_eq!(page.total(), 7);
    assert_eq!(page.try_collect::<Vec<_>>().await?, [4, 5, 6]);
    assert_eq!(items.next(), Some(7));
    Ok(())
}

/// Only the requested rows are read, and only as the caller polls the page.
#[tokio::test]
async fn streams_the_requested_window_on_demand() -> laravel::Result<()> {
    let mut rows = 1_u64..=6;
    let mut page = Page::paginate_with(PageOptions::from(3).per_page(2), 6, |limit, offset| {
        assert_eq!((limit, offset), (2, 4));
        iter(
            rows.by_ref()
                .filter(move |id| *id > offset && *id <= offset + limit)
                .map(Ok),
        )
    });

    assert_eq!((page.current_page(), page.per_page(), page.total()), (3, 2, 6));
    assert_eq!(page.try_next().await?, Some(5));
    drop(page);
    assert_eq!(rows.next(), Some(6));
    Ok(())
}

/// A page beyond the count stays empty even if the underlying rows change.
#[tokio::test]
async fn skips_the_row_source_past_the_end() -> laravel::Result<()> {
    let mut opened = false;
    let mut page = Page::paginate(u64::MAX, 15, |_, _| {
        opened = true;
        iter([Ok(16)])
    });

    assert_eq!(page.current_page(), u64::from(u32::MAX));
    assert_eq!(page.total(), 15);
    assert_eq!(page.try_next().await?, None);
    assert!(!opened);
    Ok(())
}
