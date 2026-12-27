#![cfg(target_os = "linux")]

//! Bucket operations must do what they say. The restored gateway answered
//! DeleteBucket with 204 without deleting anything, HeadBucket with 200 for every
//! name, ListBuckets with one invented bucket named after the access key, and
//! created buckets on any PUT. Each test checks the volume directory as well as
//! the HTTP answer.

mod common;
use common::*;

#[tokio::test]
async fn list_buckets_lists_the_real_top_level_directories_only() {
    let gw = start().await;
    gw.mkbucket("alpha-bucket");
    gw.mkbucket("beta-bucket");
    std::fs::create_dir(gw.path(".hidden")).unwrap();
    std::fs::write(gw.path("loose.txt"), b"x").unwrap();
    let r = get(&gw.url("/")).await;
    assert_eq!(r.status, 200);
    let t = r.text();
    assert!(t.contains("<Name>alpha-bucket</Name>"), "{t}");
    assert!(t.contains("<Name>beta-bucket</Name>"), "{t}");
    assert!(
        !t.contains(ACCESS_KEY),
        "invented bucket named after the key: {t}"
    );
    assert!(!t.contains("loose.txt") && !t.contains(".hidden"), "{t}");
    assert_eq!(t.matches("<Bucket>").count(), 2, "{t}");
}

#[tokio::test]
async fn an_empty_volume_has_no_buckets() {
    let gw = start().await;
    let t = get(&gw.url("/")).await.text();
    assert_eq!(t.matches("<Bucket>").count(), 0, "{t}");
}

#[tokio::test]
async fn create_bucket_makes_a_directory_and_is_idempotent() {
    let gw = start().await;
    assert_eq!(put(&gw.url("/photos-2026"), b"").await.status, 200);
    assert!(gw.path("photos-2026").is_dir());
    assert!(!gw.path("photos-2026/.teagarden_bucket").exists());
    // Creating it again reports the bucket you already own, without error.
    assert_eq!(put(&gw.url("/photos-2026"), b"").await.status, 200);
    let t = get(&gw.url("/")).await.text();
    assert!(t.contains("<Name>photos-2026</Name>"), "{t}");
}

#[tokio::test]
async fn create_bucket_refuses_invalid_names_and_creates_nothing() {
    let gw = start().await;
    for name in [
        "ab",
        "UPPER",
        "under_score",
        "-lead",
        "trail-",
        "a..b",
        ".hidden",
        "1.2.3.4",
    ] {
        let r = put(&gw.url(&format!("/{name}")), b"").await;
        assert_eq!(r.status, 400, "{name}: {}", r.text());
        assert_eq!(r.code().as_deref(), Some("InvalidBucketName"), "{name}");
    }
    let entries: Vec<_> = std::fs::read_dir(gw.dir.path()).unwrap().collect();
    assert!(entries.is_empty(), "invalid names created {entries:?}");
}

#[tokio::test]
async fn head_bucket_is_404_for_a_bucket_that_does_not_exist() {
    let gw = start().await;
    gw.mkbucket("real-bucket");
    assert_eq!(head(&gw.url("/real-bucket")).await.status, 200);
    assert_eq!(head(&gw.url("/no-such-bucket")).await.status, 404);
    // A file at the volume root is not a bucket.
    std::fs::write(gw.path("afile"), b"x").unwrap();
    assert_eq!(head(&gw.url("/afile")).await.status, 404);
}

#[tokio::test]
async fn delete_bucket_removes_an_empty_bucket() {
    let gw = start().await;
    gw.mkbucket("doomed-bucket");
    let r = delete(&gw.url("/doomed-bucket")).await;
    assert_eq!(r.status, 204, "{}", r.text());
    assert!(
        !gw.path("doomed-bucket").exists(),
        "204 but the bucket is still there"
    );
    assert_eq!(head(&gw.url("/doomed-bucket")).await.status, 404);
}

#[tokio::test]
async fn delete_bucket_refuses_a_bucket_with_objects_and_changes_nothing() {
    let gw = start().await;
    gw.mkbucket("full-bucket");
    assert_eq!(
        put(&gw.url("/full-bucket/a/b.txt"), b"keep").await.status,
        200
    );
    let r = delete(&gw.url("/full-bucket")).await;
    assert_eq!(r.status, 409, "{}", r.text());
    assert_eq!(r.code().as_deref(), Some("BucketNotEmpty"));
    assert_eq!(
        std::fs::read(gw.path("full-bucket/a/b.txt")).unwrap(),
        b"keep"
    );
}

// Found by the boto3 interop run: an S3 client deletes every object and then the
// bucket. Objects live in directories ("a/b.txt" is a/ and b.txt), and deleting the
// last object left the empty directories behind, so DeleteBucket said
// BucketNotEmpty for a bucket with no objects in it.
#[tokio::test]
async fn a_bucket_whose_objects_were_all_deleted_can_be_deleted() {
    let gw = start().await;
    gw.mkbucket("emptied-bucket");
    for key in ["top.txt", "a/b.txt", "a/c/d.txt", "e/f.txt"] {
        let r = put(&gw.url(&format!("/emptied-bucket/{key}")), b"x").await;
        assert_eq!(r.status, 200, "{key}");
    }
    for key in ["top.txt", "a/b.txt", "a/c/d.txt", "e/f.txt"] {
        let r = delete(&gw.url(&format!("/emptied-bucket/{key}"))).await;
        assert_eq!(r.status, 204, "{key}");
    }
    // No objects are left, so the listing is empty and the bucket can go.
    let t = get(&gw.url("/emptied-bucket?list-type=2")).await.text();
    assert!(t.contains("<KeyCount>0</KeyCount>"), "{t}");
    let r = delete(&gw.url("/emptied-bucket")).await;
    assert_eq!(r.status, 204, "{}", r.text());
    assert!(!gw.path("emptied-bucket").exists());
}

#[tokio::test]
async fn deleting_a_bucket_never_removes_an_object_hidden_below_empty_directories() {
    let gw = start().await;
    gw.mkbucket("mixed-bucket");
    std::fs::create_dir_all(gw.path("mixed-bucket/empty/deeper")).unwrap();
    assert_eq!(
        put(&gw.url("/mixed-bucket/x/y/z.txt"), b"keep")
            .await
            .status,
        200
    );
    let r = delete(&gw.url("/mixed-bucket")).await;
    assert_eq!(r.status, 409, "{}", r.text());
    assert_eq!(
        std::fs::read(gw.path("mixed-bucket/x/y/z.txt")).unwrap(),
        b"keep"
    );
}

#[tokio::test]
async fn delete_bucket_of_a_missing_bucket_is_404_and_never_touches_the_root() {
    let gw = start().await;
    gw.mkbucket("neighbour");
    assert_eq!(delete(&gw.url("/missing-bucket")).await.status, 404);
    assert!(gw.dir.path().is_dir());
    assert!(gw.path("neighbour").is_dir());
}

#[tokio::test]
async fn listing_a_missing_bucket_is_no_such_bucket_not_an_empty_list() {
    let gw = start().await;
    let r = get(&gw.url("/nope-bucket")).await;
    assert_eq!(r.status, 404, "{}", r.text());
    assert_eq!(r.code().as_deref(), Some("NoSuchBucket"));
    let r = get(&gw.url("/nope-bucket?location")).await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn writing_into_a_missing_bucket_fails_and_does_not_create_it() {
    let gw = start().await;
    let r = put(&gw.url("/ghost-bucket/key.txt"), b"data").await;
    assert_eq!(r.status, 404, "{}", r.text());
    assert_eq!(r.code().as_deref(), Some("NoSuchBucket"));
    assert!(!gw.path("ghost-bucket").exists(), "PUT created the bucket");
    let r = post(&gw.url("/ghost-bucket/key.txt?uploads"), b"").await;
    assert_eq!(r.status, 404, "{}", r.text());
}
