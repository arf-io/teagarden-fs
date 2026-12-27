#!/usr/bin/env python3
"""Real-client S3 interop test for the teagarden S3 gateway.

Drives the gateway with **boto3** (a real AWS SDK doing real SigV4 signing and
the built-in ListObjectsV2 paginator) to prove ListObjectsV2 pagination,
delimiter/CommonPrefixes, and continuation tokens are wire-compatible with a
genuine S3 client — not just our own self-consistent HTTP tests.

Usage: s3_interop_test.py <endpoint_url> <access_key> <secret_key> <region>
Exits non-zero on any failure.
"""
import hashlib
import os
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

import boto3
from boto3.s3.transfer import TransferConfig
from botocore.config import Config
from botocore.exceptions import ClientError


def main():
    endpoint, access_key, secret_key, region = sys.argv[1:5]
    s3 = boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region,
        config=Config(
            s3={"addressing_style": "path"},
            signature_version="s3v4",
            retries={"max_attempts": 2},
        ),
    )

    bucket = "interop"
    s3.create_bucket(Bucket=bucket)

    # ---- Build a dataset: a flat set + a delimiter hierarchy + top-level keys.
    flat = [f"obj/{i:05}.dat" for i in range(1200)]
    dirs = 50
    hier = [f"dir{d:03}/file{f}.txt" for d in range(dirs) for f in range(5)]
    tops = ["a-top.txt", "m-top.txt", "z-top.txt"]
    all_keys = flat + hier + tops

    def put(k):
        s3.put_object(Bucket=bucket, Key=k, Body=b"x")

    with ThreadPoolExecutor(max_workers=32) as ex:
        list(ex.map(put, all_keys))
    print(f"PUT {len(all_keys)} objects")

    paginator = s3.get_paginator("list_objects_v2")

    # ---- 1) Flat pagination: every key exactly once across pages.
    seen = []
    pages = 0
    for page in paginator.paginate(
        Bucket=bucket, Prefix="obj/", PaginationConfig={"PageSize": 100}
    ):
        pages += 1
        seen += [o["Key"] for o in page.get("Contents", [])]
    assert pages > 1, "expected multiple pages for 1200 objects at PageSize=100"
    assert sorted(seen) == sorted(flat), (
        f"flat pagination mismatch: got {len(seen)} keys, "
        f"{len(set(seen))} unique, expected {len(flat)}"
    )
    print(f"flat pagination OK: {len(seen)} keys across {pages} pages")

    # ---- 2) Delimiter rollup: CommonPrefixes unduplicated across pages.
    prefixes = []
    contents = []
    for page in paginator.paginate(
        Bucket=bucket, Delimiter="/", PaginationConfig={"PageSize": 7}
    ):
        prefixes += [p["Prefix"] for p in page.get("CommonPrefixes", [])]
        contents += [o["Key"] for o in page.get("Contents", [])]
    assert len(prefixes) == len(set(prefixes)), (
        f"duplicate CommonPrefixes across pages: {prefixes}"
    )
    assert sorted(prefixes) == sorted([f"dir{d:03}/" for d in range(dirs)] + ["obj/"]), (
        f"unexpected CommonPrefixes: {sorted(prefixes)}"
    )
    assert sorted(contents) == sorted(tops), (
        f"only top-level keys should be Contents under delimiter=/: {sorted(contents)}"
    )
    print(f"delimiter rollup OK: {len(prefixes)} prefixes, {len(contents)} top-level keys")

    # ---- 3) start-after (V2) is exclusive.
    resp = s3.list_objects_v2(Bucket=bucket, StartAfter="obj/00010.dat", Prefix="obj/")
    first = resp["Contents"][0]["Key"]
    assert first == "obj/00011.dat", f"start-after off-by-one: first={first}"
    print("start-after OK")

    # ---- 4) GetObject round-trip (proves SigV4 GET signing too).
    body = s3.get_object(Bucket=bucket, Key="obj/00000.dat")["Body"].read()
    assert body == b"x", f"get_object body mismatch: {body!r}"
    print("get_object OK")

    # ---- 5) Ranged GET returns exactly the requested bytes (206).
    payload = bytes(range(256)) * 40
    s3.put_object(Bucket=bucket, Key="range.bin", Body=payload)
    resp = s3.get_object(Bucket=bucket, Key="range.bin", Range="bytes=100-199")
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 206, resp["ResponseMetadata"]
    assert resp["Body"].read() == payload[100:200], "range body mismatch"
    print("range GET OK")

    # ---- 6) Multipart upload through the SDK's transfer manager (5 MiB parts).
    big = os.urandom(12 * 1024 * 1024)
    with tempfile.NamedTemporaryFile() as f:
        f.write(big)
        f.flush()
        s3.upload_file(
            f.name,
            bucket,
            "multi/big.bin",
            Config=TransferConfig(multipart_threshold=5 * 1024 * 1024,
                                  multipart_chunksize=5 * 1024 * 1024),
        )
    got = s3.get_object(Bucket=bucket, Key="multi/big.bin")["Body"].read()
    assert hashlib.sha256(got).hexdigest() == hashlib.sha256(big).hexdigest(), (
        "multipart object differs from what was uploaded"
    )
    print("multipart OK (12 MiB in 5 MiB parts)")

    # ---- 7) What the gateway cannot do is refused, not faked.
    def refused(label, fn, want):
        try:
            fn()
        except ClientError as e:
            code = e.response["ResponseMetadata"]["HTTPStatusCode"]
            assert code == want, f"{label}: expected HTTP {want}, got {code}: {e}"
            return
        raise AssertionError(f"{label}: the gateway accepted a request it cannot honour")

    refused("CopyObject", lambda: s3.copy_object(
        Bucket=bucket, Key="copy.bin", CopySource={"Bucket": bucket, "Key": "range.bin"}), 501)
    refused("user metadata", lambda: s3.put_object(
        Bucket=bucket, Key="meta.bin", Body=b"x", Metadata={"k": "v"}), 501)
    refused("non-empty DeleteBucket", lambda: s3.delete_bucket(Bucket=bucket), 409)
    for k in ("copy.bin", "meta.bin"):
        try:
            s3.head_object(Bucket=bucket, Key=k)
        except ClientError as e:
            assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 404
        else:
            raise AssertionError(f"{k} was stored by a refused request")
    print("refusals OK")

    # ---- 8) DeleteObjects (batch), then an empty bucket can be removed.
    keys = [o["Key"] for page in paginator.paginate(Bucket=bucket) for o in page.get("Contents", [])]
    for i in range(0, len(keys), 1000):
        chunk = keys[i:i + 1000]
        resp = s3.delete_objects(
            Bucket=bucket, Delete={"Objects": [{"Key": k} for k in chunk], "Quiet": True})
        assert not resp.get("Errors"), resp.get("Errors")
    left = s3.list_objects_v2(Bucket=bucket).get("KeyCount", 0)
    assert left == 0, f"{left} keys left after DeleteObjects"
    print(f"DeleteObjects OK ({len(keys)} keys)")

    s3.delete_bucket(Bucket=bucket)
    names = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    assert bucket not in names, f"bucket still listed after DeleteBucket: {names}"
    print("DeleteBucket OK")

    print("ALL S3 INTEROP CHECKS PASSED")


if __name__ == "__main__":
    main()
