#!/usr/bin/env python3
#
# Copyright 2021 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unit test for testbench.grpc."""

import base64
import collections
import datetime
import json
import os
import threading
import time
import unittest
import unittest.mock

import crc32c
import grpc
import grpc_status
from google.protobuf import field_mask_pb2, timestamp_pb2
from google.rpc import status_pb2

import gcs
import testbench
from google.iam.v1 import iam_policy_pb2, policy_pb2
from google.storage.v2 import storage_pb2, storage_pb2_grpc


class TestGrpc(unittest.TestCase):
    def mock_context(self):
        context = unittest.mock.Mock()
        context.invocation_metadata = unittest.mock.Mock(return_value=dict())
        return context

    def setUp(self):
        self.db = testbench.database.Database.init()
        request = testbench.common.FakeRequest(
            args={},
            data=json.dumps({"name": "bucket-name"}),
        )
        self.bucket, _ = gcs.bucket.Bucket.init(request, None)
        self.db.insert_bucket(self.bucket, None)
        self.grpc = testbench.grpc_server.StorageServicer(self.db)

    def test_insert_test_bucket(self):
        os.environ.pop("GOOGLE_CLOUD_CPP_STORAGE_TEST_BUCKET_NAME", None)
        database = testbench.database.Database.init()
        server = testbench.grpc_server.StorageServicer(database)
        names = {b.metadata.name for b in database.list_bucket("", "", None, None)[0]}
        self.assertEqual(names, set())

        os.environ["GOOGLE_CLOUD_CPP_STORAGE_TEST_BUCKET_NAME"] = "test-bucket-1"
        database = testbench.database.Database.init()
        server = testbench.grpc_server.StorageServicer(database)
        names = {b.metadata.name for b in database.list_bucket("", "", None, None)[0]}
        self.assertIn("projects/_/buckets/test-bucket-1", names)

    def test_delete_bucket(self):
        # Verify the bucket can be found using REST
        b = self.db.get_bucket("bucket-name", context=None)
        self.assertIsNotNone(b)
        # Delete the bucket using gRPC
        context = unittest.mock.Mock()
        _ = self.grpc.DeleteBucket(
            storage_pb2.DeleteBucketRequest(name="projects/_/buckets/bucket-name"),
            context,
        )
        # Verify the bucket is deleted
        with self.assertRaises(testbench.error.RestException) as rest:
            _ = self.db.get_bucket("bucket-name", context=None)
        self.assertEqual(rest.exception.code, 404)

    def test_get_bucket(self):
        context = unittest.mock.Mock()
        response = self.grpc.GetBucket(
            storage_pb2.GetBucketRequest(name="projects/_/buckets/bucket-name"), context
        )
        self.assertEqual(response.name, "projects/_/buckets/bucket-name")
        self.assertEqual(response.bucket_id, "bucket-name")
        self.assertEqual(response, self.bucket.metadata)

    def test_create_bucket(self):
        request = storage_pb2.CreateBucketRequest(
            parent="projects/test-project",
            bucket_id="test-bucket-name",
            bucket=storage_pb2.Bucket(),
        )
        context = unittest.mock.Mock()
        response = self.grpc.CreateBucket(request, context)
        self.assertEqual(response.name, "projects/_/buckets/test-bucket-name")
        self.assertEqual(response.bucket_id, "test-bucket-name")
        self.assertTrue(response.project.startswith("projects/"))

    def test_create_bucket_predefined_acls(self):
        acls = [
            "authenticatedRead",
            "projectPrivate",
            "private",
            "publicRead",
            "publicReadWrite",
            "",
        ]
        for i, acl in enumerate(acls):
            id = "test-bucket-name-%d" % i
            request = storage_pb2.CreateBucketRequest(
                parent="projects/test-project",
                bucket_id=id,
                bucket=storage_pb2.Bucket(),
                predefined_acl=acl,
            )
            context = unittest.mock.Mock()
            response = self.grpc.CreateBucket(request, context)
            self.assertEqual(response.bucket_id, id)
            self.assertNotEqual(len(response.acl), 0, msg=response)

    def test_create_bucket_predefined_default_object_acls(self):
        acls = [
            "authenticatedRead",
            "bucketOwnerFullControl",
            "bucketOwnerRead",
            "projectPrivate",
            "private",
            "publicRead",
            "",
        ]
        for i, acl in enumerate(acls):
            id = "test-bucket-name-%d" % i
            request = storage_pb2.CreateBucketRequest(
                parent="projects/test-project",
                bucket_id=id,
                bucket=storage_pb2.Bucket(),
                predefined_default_object_acl=acl,
            )
            context = unittest.mock.Mock()
            response = self.grpc.CreateBucket(request, context)
            self.assertEqual(response.bucket_id, id)
            self.assertNotEqual(len(response.default_object_acl), 0, msg=response)

    def test_list_buckets(self):
        ids = ["bucket-3", "bucket-2", "bucket-1"]
        for id in ids:
            context = self.mock_context()
            response = self.grpc.CreateBucket(
                storage_pb2.CreateBucketRequest(
                    parent="projects/test-project",
                    bucket_id=id,
                    bucket=storage_pb2.Bucket(),
                ),
                context,
            )
            context.abort.assert_not_called()
            self.assertEqual(response.bucket_id, id)
        context = unittest.mock.Mock()
        response = self.grpc.ListBuckets(
            storage_pb2.ListBucketsRequest(parent="projects/test-project"), context
        )
        context.assert_not_called()
        expected = {("projects/_/buckets/" + id) for id in ids}
        actual = {b.name for b in response.buckets}
        self.assertEqual(actual, actual | expected)
        for b in response.buckets:
            self.assertFalse(b.HasField("owner"), msg=b)
            self.assertEqual(len(b.acl), 0, msg=b)
            self.assertEqual(len(b.default_object_acl), 0, msg=b)

    def test_list_buckets_all(self):
        ids = ["bucket-3", "bucket-2", "bucket-1"]
        for id in ids:
            context = self.mock_context()
            response = self.grpc.CreateBucket(
                storage_pb2.CreateBucketRequest(
                    parent="projects/test-project",
                    bucket_id=id,
                    bucket=storage_pb2.Bucket(),
                ),
                context,
            )
            context.abort.assert_not_called()
            self.assertEqual(response.bucket_id, id)
        context = unittest.mock.Mock()
        response = self.grpc.ListBuckets(
            storage_pb2.ListBucketsRequest(
                parent="projects/test-project",
                read_mask=field_mask_pb2.FieldMask(paths=["*"]),
            ),
            context,
        )
        context.assert_not_called()
        expected = {("projects/_/buckets/" + id) for id in ids}
        actual = {b.name for b in response.buckets}
        self.assertEqual(actual, actual | expected)
        for b in response.buckets:
            self.assertTrue(b.HasField("owner"), msg=b)
            self.assertNotEqual(len(b.acl), 0, msg=b)
            self.assertNotEqual(len(b.default_object_acl), 0, msg=b)

    def test_list_buckets_filter(self):
        ids = ["bucket-3", "bucket-2", "bucket-1"]
        for id in ids:
            context = self.mock_context()
            response = self.grpc.CreateBucket(
                storage_pb2.CreateBucketRequest(
                    parent="projects/test-project",
                    bucket_id=id,
                    bucket=storage_pb2.Bucket(),
                ),
                context,
            )
            context.abort.assert_not_called()
            self.assertEqual(response.bucket_id, id)
        context = unittest.mock.Mock()
        response = self.grpc.ListBuckets(
            storage_pb2.ListBucketsRequest(
                parent="projects/test-project",
                read_mask=field_mask_pb2.FieldMask(paths=["name", "owner", "acl"]),
            ),
            context,
        )
        context.assert_not_called()
        expected = {("projects/_/buckets/" + id) for id in ids}
        actual = {b.name for b in response.buckets}
        self.assertEqual(actual, actual | expected)
        for b in response.buckets:
            self.assertTrue(b.HasField("owner"), msg=b)
            self.assertNotEqual(len(b.acl), 0, msg=b)

    def test_list_buckets_prefix(self):
        ids = ["a-bucket-3", "b-bucket-2", "a-bucket-1"]
        for id in ids:
            context = self.mock_context()
            response = self.grpc.CreateBucket(
                storage_pb2.CreateBucketRequest(
                    parent="projects/test-project",
                    bucket_id=id,
                    bucket=storage_pb2.Bucket(),
                ),
                context,
            )
            context.abort.assert_not_called()
            self.assertEqual(response.bucket_id, id)
        context = unittest.mock.Mock()
        response = self.grpc.ListBuckets(
            storage_pb2.ListBucketsRequest(parent="projects/test-project", prefix="a-"),
            context,
        )
        context.assert_not_called()
        want = [ids[0], ids[2]]
        expected = {("projects/_/buckets/" + id) for id in want}
        actual = {b.name for b in response.buckets}
        self.assertEqual(actual, actual | expected)
        for b in response.buckets:
            self.assertFalse(b.HasField("owner"), msg=b)
            self.assertEqual(len(b.acl), 0, msg=b)
            self.assertEqual(len(b.default_object_acl), 0, msg=b)

    def test_list_buckets_failure(self):
        context = unittest.mock.Mock()
        _ = self.grpc.ListBuckets(
            storage_pb2.ListBucketsRequest(parent="test-invalid-format"), context
        )
        context.abort.assert_called_once_with(
            grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
        )

    def test_lock_bucket_retention_policy(self):
        self.assertFalse(self.bucket.metadata.retention_policy.is_locked)

        context = unittest.mock.Mock()
        response = self.grpc.LockBucketRetentionPolicy(
            storage_pb2.LockBucketRetentionPolicyRequest(
                bucket="projects/_/buckets/bucket-name",
                if_metageneration_match=self.bucket.metadata.metageneration,
            ),
            context,
        )
        self.assertEqual(response.name, "projects/_/buckets/bucket-name")
        self.assertEqual(response.bucket_id, "bucket-name")
        self.assertEqual(response, self.bucket.metadata)
        self.assertTrue(response.retention_policy.is_locked)

    def test_lock_bucket_retention_policy_invalid_preconditions(self):
        context = unittest.mock.Mock()
        _ = self.grpc.LockBucketRetentionPolicy(
            storage_pb2.LockBucketRetentionPolicyRequest(
                bucket="projects/_/buckets/bucket-name",
            ),
            context,
        )
        context.abort.assert_called_once_with(
            grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
        )

        context = unittest.mock.Mock()
        _ = self.grpc.LockBucketRetentionPolicy(
            storage_pb2.LockBucketRetentionPolicyRequest(
                bucket="projects/_/buckets/bucket-name",
                if_metageneration_match=0,
            ),
            context,
        )
        context.abort.assert_called_once_with(
            grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
        )

        context = unittest.mock.Mock()
        _ = self.grpc.LockBucketRetentionPolicy(
            storage_pb2.LockBucketRetentionPolicyRequest(
                bucket="projects/_/buckets/bucket-name",
                if_metageneration_match=-42,
            ),
            context,
        )
        context.abort.assert_called_once_with(
            grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
        )

    def test_lock_bucket_retention_policy_fails_precondition(self):
        context = unittest.mock.Mock()
        # The code depends on `context.abort()` raising an exception.
        context.abort = unittest.mock.MagicMock()
        context.abort.side_effect = grpc.RpcError()
        with self.assertRaises(grpc.RpcError):
            _ = self.grpc.LockBucketRetentionPolicy(
                storage_pb2.LockBucketRetentionPolicyRequest(
                    bucket="projects/_/buckets/bucket-name",
                    # Use a valid, but not matching pre-condition
                    if_metageneration_match=self.bucket.metadata.metageneration + 1,
                ),
                context,
            )
        context.abort.assert_called_once_with(
            grpc.StatusCode.FAILED_PRECONDITION, unittest.mock.ANY
        )

    def test_get_iam_policy(self):
        context = unittest.mock.Mock()
        response = self.grpc.GetIamPolicy(
            iam_policy_pb2.GetIamPolicyRequest(
                resource="projects/_/buckets/bucket-name"
            ),
            context,
        )
        self.assertEqual(
            sorted([b.role for b in response.bindings]),
            [
                "roles/storage.legacyBucketOwner",
                "roles/storage.legacyBucketReader",
                "roles/storage.legacyBucketWriter",
            ],
        )

    def test_set_iam_policy(self):
        context = unittest.mock.Mock()
        get = self.grpc.GetIamPolicy(
            iam_policy_pb2.GetIamPolicyRequest(
                resource="projects/_/buckets/bucket-name"
            ),
            context,
        )
        get_etag = bytes(get.etag)
        policy = policy_pb2.Policy()
        policy.CopyFrom(get)
        policy.bindings.append(
            policy_pb2.Binding(
                role="role/storage.admin", members=["user:not-a-user@example.com"]
            )
        )

        context = unittest.mock.Mock()
        set = self.grpc.SetIamPolicy(
            iam_policy_pb2.SetIamPolicyRequest(
                resource="projects/_/buckets/bucket-name", policy=policy
            ),
            context,
        )
        # Ignore the ETag field when comparing results
        policy.etag = set.etag
        self.assertEqual(set, policy)

        # A second set with the old ETag should fail.
        context = unittest.mock.Mock()
        policy.etag = get_etag
        _ = self.grpc.SetIamPolicy(
            iam_policy_pb2.SetIamPolicyRequest(
                resource="projects/_/buckets/bucket-name", policy=policy
            ),
            context,
        )
        context.abort.assert_called_once_with(
            grpc.StatusCode.FAILED_PRECONDITION, unittest.mock.ANY
        )

    def test_test_iam_permissions(self):
        context = unittest.mock.Mock()
        permissions = {
            "storage.buckets.create",
            "storage.objects.create",
            "not-storage.thing.get",
        }
        response = self.grpc.TestIamPermissions(
            iam_policy_pb2.TestIamPermissionsRequest(
                resource="projects/_/buckets/bucket-name",
                permissions=permissions,
            ),
            context,
        )
        self.assertEqual(
            set(response.permissions),
            permissions,
        )

    def test_update_bucket(self):
        # First check the default bucket state.
        context = unittest.mock.Mock()
        get = self.grpc.GetBucket(
            storage_pb2.GetBucketRequest(name="projects/_/buckets/bucket-name"), context
        )
        self.assertEqual("projects/_/buckets/bucket-name", get.name)
        self.assertEqual(dict(), get.labels)
        self.assertEqual("STANDARD", get.storage_class)
        self.assertEqual("DEFAULT", get.rpo)
        metageneration = get.metageneration

        # Then change some properties, note that we set some attributes but not the
        # corresponding field mask, those should not change.
        context = unittest.mock.Mock()
        request = storage_pb2.UpdateBucketRequest(
            bucket=storage_pb2.Bucket(
                name="projects/_/buckets/bucket-name",
                labels={"key": "value"},
                storage_class="NEARLINE",
                rpo="ASYNC_TURBO",
                acl=get.acl,
                default_object_acl=get.default_object_acl,
            ),
            update_mask=field_mask_pb2.FieldMask(
                paths=["labels", "rpo", "acl", "default_object_acl"]
            ),
        )
        response = self.grpc.UpdateBucket(request, context)
        self.assertEqual("projects/_/buckets/bucket-name", response.name)
        self.assertEqual({"key": "value"}, response.labels)
        self.assertEqual("STANDARD", response.storage_class)
        self.assertEqual("ASYNC_TURBO", response.rpo)
        self.assertLess(metageneration, response.metageneration)

        # Finally verify the changes are persisted
        context = unittest.mock.Mock()
        get = self.grpc.GetBucket(
            storage_pb2.GetBucketRequest(name="projects/_/buckets/bucket-name"), context
        )
        self.assertEqual("projects/_/buckets/bucket-name", get.name)
        self.assertEqual({"key": "value"}, get.labels)
        self.assertEqual("STANDARD", get.storage_class)
        self.assertEqual("ASYNC_TURBO", get.rpo)

    def test_update_bucket_invalid_masks(self):
        for invalid in [
            "name",
            "bucket_id",
            "project",
            "metageneration",
            "location",
            "location_type",
            "create_time",
            "update_time",
            "owner",
            "not-a-valid-field",
        ]:
            context = unittest.mock.Mock()
            _ = self.grpc.UpdateBucket(
                storage_pb2.UpdateBucketRequest(
                    bucket=storage_pb2.Bucket(name="projects/_/buckets/bucket-name"),
                    update_mask=field_mask_pb2.FieldMask(paths=[invalid]),
                ),
                context,
            )
            context.abort.assert_called_once_with(
                grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
            )

    def test_update_bucket_autoclass(self):
        context = unittest.mock.Mock()
        get = self.grpc.GetBucket(
            storage_pb2.GetBucketRequest(name="projects/_/buckets/bucket-name"), context
        )
        metageneration = get.metageneration

        # Change the autoclass.
        context = unittest.mock.Mock()
        request = storage_pb2.UpdateBucketRequest(
            bucket=storage_pb2.Bucket(
                name="projects/_/buckets/bucket-name",
                autoclass=storage_pb2.Bucket.Autoclass(enabled=True),
            ),
            update_mask=field_mask_pb2.FieldMask(paths=["autoclass"]),
        )
        response = self.grpc.UpdateBucket(request, context)
        self.assertEqual("projects/_/buckets/bucket-name", response.name)
        self.assertEqual(True, response.autoclass.enabled)
        self.assertEqual(response.update_time, response.autoclass.toggle_time)
        self.assertLess(metageneration, response.metageneration)

    def test_update_bucket_labels(self):
        request = storage_pb2.CreateBucketRequest(
            parent="projects/test-project",
            bucket_id="test-bucket-name",
            bucket=storage_pb2.Bucket(labels={"k0": "v0", "k1": "v1", "k2": "v2"}),
        )
        context = unittest.mock.Mock()
        response = self.grpc.CreateBucket(request, context)
        self.assertEqual(response.labels, {"k0": "v0", "k1": "v1", "k2": "v2"})

        # Change the value of a label, remove one label, leave one label unchanged,
        # and insert a new label
        request = storage_pb2.UpdateBucketRequest(
            bucket=storage_pb2.Bucket(
                name="projects/_/buckets/test-bucket-name",
                labels={"k0": "new-v0", "k3": "v3"},
            ),
            update_mask=field_mask_pb2.FieldMask(
                paths=["labels.k0", "labels.k1", "labels.k3"]
            ),
        )
        context = unittest.mock.Mock()
        response = self.grpc.UpdateBucket(request, context)
        self.assertEqual(response.labels, {"k0": "new-v0", "k2": "v2", "k3": "v3"})

        # Finally verify the changes are persisted
        context = unittest.mock.Mock()
        get = self.grpc.GetBucket(
            storage_pb2.GetBucketRequest(name="projects/_/buckets/test-bucket-name"),
            context,
        )
        self.assertEqual(get.labels, {"k0": "new-v0", "k2": "v2", "k3": "v3"})

    def test_update_bucket_acls(self):
        request = storage_pb2.CreateBucketRequest(
            parent="projects/test-project",
            bucket_id="test-bucket-name",
            bucket=storage_pb2.Bucket(),
        )
        context = unittest.mock.Mock()
        response = self.grpc.CreateBucket(request, context)
        context.abort.assert_not_called()

        new_acl = list(response.acl)
        new_acl.append(
            storage_pb2.BucketAccessControl(
                entity="serviceAccount:fake-sa@fake-project.example.com",
                role="READER",
            )
        )
        new_default_object_acl = list(response.default_object_acl)
        new_default_object_acl.append(
            storage_pb2.ObjectAccessControl(
                entity="allAuthenticatedUsers",
                role="READER",
            )
        )
        request = storage_pb2.UpdateBucketRequest(
            bucket=storage_pb2.Bucket(
                name="projects/_/buckets/test-bucket-name",
                acl=list(new_acl),
                default_object_acl=list(new_default_object_acl),
            ),
            if_metageneration_match=response.metageneration,
            update_mask=field_mask_pb2.FieldMask(paths=["acl", "default_object_acl"]),
        )
        context = unittest.mock.Mock()
        response = self.grpc.UpdateBucket(request, context)
        context.abort.assert_not_called()
        self.assertEqual(response.acl, new_acl)
        self.assertEqual(response.default_object_acl, new_default_object_acl)

    def test_update_bucket_soft_delete(self):
        policy = storage_pb2.Bucket.SoftDeletePolicy()
        policy.retention_duration.FromTimedelta(datetime.timedelta(seconds=30 * 86400))
        request = storage_pb2.CreateBucketRequest(
            parent="projects/test-project",
            bucket_id="test-bucket-name",
            bucket=storage_pb2.Bucket(soft_delete_policy=policy),
        )
        context = unittest.mock.Mock()
        response = self.grpc.CreateBucket(request, context)
        context.abort.assert_not_called()
        self.assertEqual(
            response.soft_delete_policy.retention_duration, policy.retention_duration
        )
        self.assertNotEqual(
            response.soft_delete_policy.effective_time, timestamp_pb2.Timestamp()
        )

        policy = storage_pb2.Bucket.SoftDeletePolicy()
        policy.retention_duration.FromTimedelta(datetime.timedelta(seconds=60 * 86400))
        request = storage_pb2.UpdateBucketRequest(
            bucket=storage_pb2.Bucket(
                name="projects/_/buckets/test-bucket-name",
                soft_delete_policy=policy,
            ),
            if_metageneration_match=response.metageneration,
            update_mask=field_mask_pb2.FieldMask(paths=["soft_delete_policy"]),
        )
        context = unittest.mock.Mock()
        response = self.grpc.UpdateBucket(request, context)
        context.abort.assert_not_called()
        self.assertEqual(
            response.soft_delete_policy.retention_duration, policy.retention_duration
        )
        self.assertNotEqual(
            response.soft_delete_policy.effective_time, timestamp_pb2.Timestamp()
        )

        policy = storage_pb2.Bucket.SoftDeletePolicy()
        policy.retention_duration.FromTimedelta(
            datetime.timedelta(seconds=30 * 86400, milliseconds=500)
        )
        request = storage_pb2.UpdateBucketRequest(
            bucket=storage_pb2.Bucket(
                name="projects/_/buckets/test-bucket-name",
                soft_delete_policy=policy,
            ),
            if_metageneration_match=response.metageneration,
            update_mask=field_mask_pb2.FieldMask(paths=["soft_delete_policy"]),
        )
        context = unittest.mock.Mock()
        context.abort = unittest.mock.MagicMock()
        context.abort.side_effect = grpc.RpcError()
        with self.assertRaises(grpc.RpcError):
            _ = self.grpc.UpdateBucket(request, context)
        context.abort.assert_called_once_with(
            grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
        )

    def test_compose_object(self):
        payloads = {
            "fox": b"The quick brown fox jumps over the lazy dog\n",
            "zebra": b"How vexingly quick daft zebras jump!\n",
        }
        source_objects = []
        for name, media in payloads.items():
            request = testbench.common.FakeRequest(
                args={"name": name}, data=media, headers={}, environ={}
            )
            blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
            self.db.insert_object("bucket-name", blob, None)
            source_objects.append(
                storage_pb2.ComposeObjectRequest.SourceObject(
                    name=name,
                    generation=blob.metadata.generation,
                )
            )
        context = unittest.mock.Mock()
        context.invocation_metadata = unittest.mock.MagicMock(return_value=dict())
        response = self.grpc.ComposeObject(
            storage_pb2.ComposeObjectRequest(
                destination=storage_pb2.Object(
                    name="composed-object-name", bucket="projects/_/buckets/bucket-name"
                ),
                source_objects=source_objects,
            ),
            context,
        )
        expected_media = b"".join([p for _, p in payloads.items()])
        self.assertEqual(response.size, len(expected_media))

        # Verify the newly created object has the right contents
        context = unittest.mock.Mock()
        response = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="composed-object-name"
            ),
            context,
        )
        self.assertEqual(response.bucket, "projects/_/buckets/bucket-name")
        self.assertEqual(response.name, "composed-object-name")
        self.assertNotEqual(0, response.generation)
        self.assertEqual(response.size, len(expected_media))

    def test_compose_object_bad_inputs(self):
        SourceObject = storage_pb2.ComposeObjectRequest.SourceObject
        test_cases = {
            "missing sources": storage_pb2.ComposeObjectRequest(
                destination=storage_pb2.Object(
                    name="composed-object-name", bucket="projects/_/buckets/bucket-name"
                ),
            ),
            "missing destination.name": storage_pb2.ComposeObjectRequest(
                destination=storage_pb2.Object(
                    name="", bucket="projects/_/buckets/bucket-name"
                ),
                source_objects=[SourceObject(name="zebra")],
            ),
            "missing destination.bucket": storage_pb2.ComposeObjectRequest(
                destination=storage_pb2.Object(name="composed-object-name", bucket=""),
                source_objects=[SourceObject(name="zebra")],
            ),
            "missing source name": storage_pb2.ComposeObjectRequest(
                destination=storage_pb2.Object(
                    name="composed-object-name", bucket="projects/_/buckets/bucket-name"
                ),
                source_objects=[SourceObject(name="")],
            ),
            "too many source objects": storage_pb2.ComposeObjectRequest(
                destination=storage_pb2.Object(
                    name="composed-object-name", bucket="projects/_/buckets/bucket-name"
                ),
                source_objects=[SourceObject(name="zebra")] * 64,
            ),
        }
        for name, request in test_cases.items():
            context = unittest.mock.Mock(name=name)
            context.invocation_metadata = unittest.mock.MagicMock(return_value=dict())
            _ = self.grpc.ComposeObject(request, context)
            context.abort.assert_called_once_with(
                grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
            )

    def test_compose_object_failed_source_precondition(self):
        payloads = {
            "fox": b"The quick brown fox jumps over the lazy dog\n",
            "zebra": b"How vexingly quick daft zebras jump!\n",
        }
        source_objects = []
        for name, media in payloads.items():
            request = testbench.common.FakeRequest(
                args={"name": name}, data=media, headers={}, environ={}
            )
            blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
            self.db.insert_object("bucket-name", blob, None)
            source_objects.append(
                storage_pb2.ComposeObjectRequest.SourceObject(
                    name=name,
                    # Use an invalid source object precondition
                    object_preconditions=storage_pb2.ComposeObjectRequest.SourceObject.ObjectPreconditions(
                        if_generation_match=blob.metadata.generation + 10
                    ),
                )
            )
        context = unittest.mock.Mock()
        context.invocation_metadata = unittest.mock.MagicMock(return_value=dict())
        _ = self.grpc.ComposeObject(
            storage_pb2.ComposeObjectRequest(
                destination=storage_pb2.Object(
                    name="composed-object-name", bucket="projects/_/buckets/bucket-name"
                ),
                source_objects=source_objects,
            ),
            context,
        )
        context.abort.assert_called_once_with(
            grpc.StatusCode.FAILED_PRECONDITION, unittest.mock.ANY
        )

    def test_compose_object_delete_source_objects(self):
        payloads = {
            "fox": b"The quick brown fox jumps over the lazy dog\n",
            "zebra": b"How vexingly quick daft zebras jump!\n",
        }
        source_objects = []
        for name, media in payloads.items():
            request = testbench.common.FakeRequest(
                args={"name": name}, data=media, headers={}, environ={}
            )
            blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
            self.db.insert_object("bucket-name", blob, None)
            source_objects.append(
                storage_pb2.ComposeObjectRequest.SourceObject(
                    name=name,
                    generation=blob.metadata.generation,
                )
            )
        context = unittest.mock.Mock()
        context.invocation_metadata = unittest.mock.MagicMock(return_value=dict())
        response = self.grpc.ComposeObject(
            storage_pb2.ComposeObjectRequest(
                destination=storage_pb2.Object(
                    name="composed-and-deleted", bucket="projects/_/buckets/bucket-name"
                ),
                source_objects=source_objects,
                delete_source_objects=True,
            ),
            context,
        )

        # Verify the source objects are deleted
        context = unittest.mock.Mock()
        items, _ = self.db.list_object(
            storage_pb2.ListObjectsRequest(parent="projects/_/buckets/bucket-name"),
            "projects/_/buckets/bucket-name",
            context,
        )
        names = {o.name for o in items}
        for name in payloads.keys():
            self.assertNotIn(name, names)

    def test_delete_object(self):
        media = b"The quick brown fox jumps over the lazy dog"
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, context=None)
        full_bucket_name = blob.metadata.bucket
        context = unittest.mock.Mock()
        _ = self.grpc.DeleteObject(
            storage_pb2.DeleteObjectRequest(
                bucket=full_bucket_name, object="object-name"
            ),
            context,
        )
        context = unittest.mock.Mock()
        items, _ = self.db.list_object(
            storage_pb2.ListObjectsRequest(parent=full_bucket_name),
            full_bucket_name,
            context,
        )
        names = {o.name for o in items}
        self.assertNotIn("object-name", names)

    def test_cancel_resumable_write_not_found(self):
        context = unittest.mock.Mock()
        _ = self.grpc.CancelResumableWrite(
            storage_pb2.CancelResumableWriteRequest(upload_id="test-only-invalid"),
            context,
        )
        context.abort.assert_called_once_with(
            grpc.StatusCode.NOT_FOUND, unittest.mock.ANY
        )

    def test_cancel_resumable_write(self):
        start = self.grpc.StartResumableWrite(
            storage_pb2.StartResumableWriteRequest(
                write_object_spec=storage_pb2.WriteObjectSpec(
                    resource=storage_pb2.Object(
                        name="object-name", bucket="projects/_/buckets/bucket-name"
                    )
                )
            ),
            context=self.mock_context(),
        )
        self.assertIsNotNone(start.upload_id)

        context = unittest.mock.Mock()
        _ = self.grpc.CancelResumableWrite(
            storage_pb2.CancelResumableWriteRequest(upload_id=start.upload_id),
            context,
        )
        context.abort.assert_not_called()

    def test_get_object(self):
        media = b"The quick brown fox jumps over the lazy dog"
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)
        context = unittest.mock.Mock()
        response = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            context,
        )
        self.assertEqual(response.bucket, "projects/_/buckets/bucket-name")
        self.assertEqual(response.name, "object-name")
        self.assertNotEqual(0, response.generation)
        self.assertEqual(response.size, len(media))

    def test_get_object_soft_deleted(self):
        request = testbench.common.FakeRequest(
            args={},
            data=json.dumps(
                {
                    "name": "sd-bucket-name",
                    "softDeletePolicy": {"retentionDurationSeconds": 7 * 24 * 60 * 60},
                }
            ),
        )
        sd_bucket, _ = gcs.bucket.Bucket.init(request, None)
        self.db.insert_bucket(sd_bucket, None)

        media = b"The quick brown fox jumps over the lazy dog"
        request = testbench.common.FakeRequest(
            args={"name": "object-to-delete"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, sd_bucket.metadata)
        self.db.insert_object("sd-bucket-name", blob, None)

        self.db.delete_object("sd-bucket-name", "object-to-delete")

        context = unittest.mock.Mock()
        response = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/sd-bucket-name",
                object="object-to-delete",
                soft_deleted=True,
                generation=blob.metadata.generation,
            ),
            context,
        )
        self.assertEqual(response.bucket, "projects/_/buckets/sd-bucket-name")
        self.assertEqual(response.name, "object-to-delete")
        self.assertNotEqual(0, response.generation)
        self.assertEqual(response.size, len(media))

    @staticmethod
    def _create_block(desired_bytes):
        line = "A" * 127 + "\n"
        return int(desired_bytes / len(line)) * line

    def test_read_object(self):
        media = TestGrpc._create_block(5 * 1024 * 1024).encode("utf-8")
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)
        response = self.grpc.ReadObject(
            storage_pb2.ReadObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            "fake-context",
        )
        chunks = [r for r in response]
        for i, c in enumerate(chunks):
            self.assertIsNotNone(c.checksummed_data, msg=i)
            self.assertEqual(
                crc32c.crc32c(c.checksummed_data.content),
                c.checksummed_data.crc32c,
                msg=i,
            )
        expected_sizes = [2 * 1024 * 1024, 2 * 1024 * 1024, 1 * 1024 * 1024]
        self.assertEqual(
            expected_sizes, [len(c.checksummed_data.content) for c in chunks]
        )
        self.assertEqual(
            crc32c.crc32c(media),
            crc32c.crc32c(b"".join([c.checksummed_data.content for c in chunks])),
        )

    def test_read_zero_size_object(self):
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=b"", headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)
        response = self.grpc.ReadObject(
            storage_pb2.ReadObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            "fake-context",
        )
        chunks = [r for r in response]
        self.assertEqual(1, len(chunks))
        c = chunks[0]
        self.assertEqual(0, len(c.checksummed_data.content))
        self.assertEqual(0, c.checksummed_data.crc32c)

    def test_read_object_byte_range(self):
        media = TestGrpc._create_block(5 * 1024 * 1024).encode("utf-8")
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)
        response = self.grpc.ReadObject(
            storage_pb2.ReadObjectRequest(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
                read_offset=1,
                read_limit=10,
            ),
            "fake-context",
        )
        chunks = [r for r in response]
        self.assertEqual(1, len(chunks))
        c = chunks[0]
        self.assertEqual(10, len(c.checksummed_data.content))
        self.assertEqual(
            c.checksummed_data.crc32c, crc32c.crc32c(c.checksummed_data.content)
        )
        self.assertEqual(media[1:11], c.checksummed_data.content)
        self.assertEqual(1, c.content_range.start)
        self.assertEqual(11, c.content_range.end)
        self.assertEqual(len(media), c.content_range.complete_length)

    def test_read_object_read_offset_too_large(self):
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=b"abcd", headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        context = unittest.mock.Mock()
        context.abort = unittest.mock.MagicMock()
        context.invocation_metadata = unittest.mock.MagicMock(return_value=dict())
        response = self.grpc.ReadObject(
            storage_pb2.ReadObjectRequest(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
                read_offset=10,
            ),
            context,
        )
        chunks = [r for r in response]
        self.assertEqual(0, len(chunks))
        context.abort.assert_called_once()

    def test_update_object(self):
        media = b"How vexingly quick daft zebras jump!"
        request = testbench.common.FakeRequest(
            args={"name": "object-name", "metadata": {"key: value"}},
            data=media,
            headers={},
            environ={},
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        metageneration = blob.metadata.metageneration
        self.db.insert_object("bucket-name", blob, None)
        context = unittest.mock.Mock()
        request = storage_pb2.UpdateObjectRequest(
            object=storage_pb2.Object(
                bucket="projects/_/buckets/bucket-name",
                name="object-name",
                metadata={"key": "value", "new-key": "new-value"},
                content_type="text/plain",
                cache_control="fancy cache",
                acl=blob.metadata.acl,
            ),
            update_mask=field_mask_pb2.FieldMask(paths=["content_type", "metadata"]),
            predefined_acl="publicRead",
        )
        response = self.grpc.UpdateObject(request, context)
        predefined = [
            testbench.acl.get_object_entity("OWNER", None),
            "allUsers",
        ]
        self.assertEqual("text/plain", response.content_type)
        self.assertEqual(response.metadata, {"key": "value", "new-key": "new-value"})
        self.assertEqual("", response.cache_control)
        self.assertListEqual(predefined, [acl.entity for acl in response.acl])
        self.assertLess(metageneration, response.metageneration)

        # Verify the update is "persisted" as opposed to just changing the response
        context = unittest.mock.Mock()
        get = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            context,
        )
        self.assertEqual("text/plain", get.content_type)
        self.assertEqual({"key": "value", "new-key": "new-value"}, get.metadata)
        self.assertEqual("", get.cache_control)
        self.assertListEqual(predefined, [acl.entity for acl in get.acl])

    def test_update_object_invalid(self):
        media = b"How vexingly quick daft zebras jump!"
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)
        for invalid in [
            "name",
            "bucket",
            "generation",
            "metageneration",
            "storage_class",
            "size",
            "delete_time",
            "create_time",
            "component_count",
            "checksums",
            "update_time",
            "kms_key",
            "update_storage_class_time",
            "owner",
            "customer_encryption",
            "not-a-valid-field",
        ]:
            context = unittest.mock.Mock(name="testing with path=" + invalid)
            _ = self.grpc.UpdateObject(
                storage_pb2.UpdateObjectRequest(
                    object=storage_pb2.Object(
                        bucket="projects/_/buckets/bucket-name",
                        name="object-name",
                    ),
                    update_mask=field_mask_pb2.FieldMask(paths=[invalid]),
                ),
                context,
            )
            context.abort.assert_called_once_with(
                grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
            )

    def test_update_object_metadata(self):
        media = b"How vexingly quick daft zebras jump!"
        request = testbench.common.FakeRequest(
            args={"name": "object-name"},
            data=media,
            headers={},
            environ={},
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)
        blob.metadata.metadata.update({"k0": "v0", "k1": "v1", "k2": "v2"})
        # Change the value of a metadata pair, remove one metadata pai, leave
        # one unchanged, and insert a new metadata pair.
        request = storage_pb2.UpdateObjectRequest(
            object=storage_pb2.Object(
                bucket="projects/_/buckets/bucket-name",
                name="object-name",
                metadata={"k0": "new-v0", "k3": "v3"},
            ),
            update_mask=field_mask_pb2.FieldMask(
                paths=["metadata.k0", "metadata.k1", "metadata.k3"]
            ),
        )
        context = unittest.mock.Mock()
        response = self.grpc.UpdateObject(request, context)
        expected = {"k0": "new-v0", "k2": "v2", "k3": "v3"}
        self.assertEqual(response.metadata, {**response.metadata, **expected})

        # Finally verify the changes are persisted
        context = unittest.mock.Mock()
        response = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            context,
        )
        self.assertEqual(response.metadata, {**response.metadata, **expected})

    def test_update_object_contexts(self):
        media = b"How vexingly quick daft zebras jump!"
        request = testbench.common.FakeRequest(
            args={"name": "object-name"},
            data=media,
            headers={},
            environ={},
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        def assert_context_valid(contexts, key, expected_value):
            payload = contexts.custom.get(key)
            self.assertIsNotNone(payload, f"Key '{key}' missing from custom contexts")
            self.assertEqual(payload.value, expected_value)
            # Verify timestamps are set (non-default)
            self.assertGreater(
                payload.create_time.seconds, 0, f"create_time not set for {key}"
            )
            self.assertGreater(
                payload.update_time.seconds, 0, f"update_time not set for {key}"
            )

        request = storage_pb2.UpdateObjectRequest(
            object=storage_pb2.Object(
                bucket="projects/_/buckets/bucket-name",
                name="object-name",
                contexts=storage_pb2.ObjectContexts(
                    custom={
                        "location": storage_pb2.ObjectCustomContextPayload(
                            value="Canada"
                        ),
                        "year": storage_pb2.ObjectCustomContextPayload(value="2026"),
                    }
                ),
            ),
            update_mask=field_mask_pb2.FieldMask(
                paths=["contexts.custom.location", "contexts.custom.year"]
            ),
        )
        context = unittest.mock.Mock()
        response = self.grpc.UpdateObject(request, context)
        assert_context_valid(response.contexts, "location", "Canada")
        assert_context_valid(response.contexts, "year", "2026")

        # Finally verify the changes are persisted
        context = unittest.mock.Mock()
        response = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            context,
        )
        assert_context_valid(response.contexts, "location", "Canada")
        assert_context_valid(response.contexts, "year", "2026")

    def test_update_object_contexts_invalid(self):
        media = b"How vexingly quick daft zebras jump!"
        request = testbench.common.FakeRequest(
            args={"name": "object-name"},
            data=media,
            headers={},
            environ={},
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        def assert_invalid_context(custom_dict):
            context = unittest.mock.Mock()
            request = storage_pb2.UpdateObjectRequest(
                object=storage_pb2.Object(
                    bucket="projects/_/buckets/bucket-name",
                    name="object-name",
                    contexts=storage_pb2.ObjectContexts(
                        custom={
                            k: storage_pb2.ObjectCustomContextPayload(value=v)
                            for k, v in custom_dict.items()
                        }
                    ),
                ),
                # Using the broader 'contexts' mask to trigger the replacement logic
                # and evaluate the entire custom dictionary we just built
                update_mask=field_mask_pb2.FieldMask(paths=["contexts"]),
            )
            _ = self.grpc.UpdateObject(request, context)
            context.abort.assert_called_once_with(
                grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
            )

        # --- Keys cannot begin with reserved 'goog' ---
        assert_invalid_context({"googlekey": "value"})

        # --- Must begin with an alphanumeric character ---
        assert_invalid_context({"-badkey": "value"})  # Bad Key
        assert_invalid_context({"validKey": ".badvalue"})  # Bad Value

        # --- Cannot contain ', \", \\, or / ---
        assert_invalid_context({"bad'key": "value"})
        assert_invalid_context({"validKey": 'bad"value'})
        assert_invalid_context({"validKey": "bad/value"})
        assert_invalid_context({"validKey": "bad\\value"})

        # --- Must be between 1 and 256 UTF-8 code units ---
        assert_invalid_context({"": "value"})  # 0 length key
        assert_invalid_context({"key": ""})  # 0 length value
        assert_invalid_context({"a" * 257: "value"})  # Key too long
        assert_invalid_context({"key": "v" * 257})  # Value too long

        # --- Limit to 50 entries per object ---
        too_many_contexts = {f"key{i}": "val" for i in range(51)}
        assert_invalid_context(too_many_contexts)

    def test_update_object_acl(self):
        media = b"How vexingly quick daft zebras jump!"
        request = testbench.common.FakeRequest(
            args={"name": "object-name"},
            data=media,
            headers={},
            environ={},
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)
        new_acl = list(blob.metadata.acl)
        new_acl.append(
            storage_pb2.ObjectAccessControl(
                entity="allAuthenticatedUsers", role="READER"
            )
        )
        request = storage_pb2.UpdateObjectRequest(
            object=storage_pb2.Object(
                bucket="projects/_/buckets/bucket-name",
                name="object-name",
                acl=list(new_acl),
            ),
            update_mask=field_mask_pb2.FieldMask(paths=["acl"]),
        )
        context = unittest.mock.Mock()
        response = self.grpc.UpdateObject(request, context)
        context.abort.assert_not_called()
        self.assertEqual(new_acl, response.acl)

    def test_object_write(self):
        QUANTUM = 256 * 1024
        media = TestGrpc._create_block(2 * QUANTUM + QUANTUM / 2).encode("utf-8")

        offset = 0
        content = media[0:QUANTUM]
        r1 = storage_pb2.WriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource={
                    "name": "object-name",
                    "bucket": "projects/_/buckets/bucket-name",
                },
            ),
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=False,
        )

        offset = QUANTUM
        content = media[QUANTUM : 2 * QUANTUM]
        r2 = storage_pb2.WriteObjectRequest(
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=False,
        )

        offset = 2 * QUANTUM
        content = media[QUANTUM:]
        r3 = storage_pb2.WriteObjectRequest(
            write_offset=QUANTUM,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=True,
        )

        write = self.grpc.WriteObject([r1, r2, r3], context=self.mock_context())
        self.assertIsNotNone(write)
        self.assertIsNotNone(write.resource)
        blob = write.resource
        self.assertEqual(blob.name, "object-name", msg=write)
        self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")

    def test_object_write_invalid_request(self):
        context = unittest.mock.Mock()
        context.abort = unittest.mock.MagicMock()
        write = self.grpc.WriteObject([], context)
        context.abort.assert_called_once()
        self.assertIsNone(write)

    def test_object_write_incomplete(self):
        QUANTUM = 256 * 1024
        media = TestGrpc._create_block(2 * QUANTUM + QUANTUM / 2).encode("utf-8")

        offset = 0
        content = media[0:QUANTUM]
        r1 = storage_pb2.WriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource={
                    "name": "object-name",
                    "bucket": "projects/_/buckets/bucket-name",
                },
            ),
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=False,
        )

        context = self.mock_context()
        context.abort = unittest.mock.MagicMock()
        write = self.grpc.WriteObject([r1], context)
        context.abort.assert_called_once()
        self.assertIsNone(write)

    def test_object_write_conditional(self):
        media = TestGrpc._create_block(1024).encode("utf-8")
        r1 = storage_pb2.WriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource={
                    "name": "object-name",
                    "bucket": "projects/_/buckets/bucket-name",
                },
                if_generation_match=0,
            ),
            write_offset=0,
            checksummed_data=storage_pb2.ChecksummedData(
                content=media, crc32c=crc32c.crc32c(media)
            ),
            finish_write=True,
        )

        write = self.grpc.WriteObject([r1], context=self.mock_context())
        self.assertIsNotNone(write)
        self.assertIsNotNone(write.resource)
        blob = write.resource
        self.assertEqual(blob.name, "object-name", msg=write)
        self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")

    def test_object_write_conditional_overwrite(self):
        media = TestGrpc._create_block(1024).encode("utf-8")
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        media = TestGrpc._create_block(1024).encode("utf-8")
        r1 = storage_pb2.WriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource={
                    "name": "object-name",
                    "bucket": "projects/_/buckets/bucket-name",
                },
                if_generation_match=0,
            ),
            write_offset=0,
            checksummed_data=storage_pb2.ChecksummedData(
                content=media, crc32c=crc32c.crc32c(media)
            ),
            finish_write=True,
        )
        context = unittest.mock.Mock()
        context.abort = unittest.mock.MagicMock()
        context.invocation_metadata = unittest.mock.MagicMock(return_value=dict())
        self.grpc.WriteObject([r1], context=context)
        context.abort.assert_called_once()

    def test_restore_object(self):
        # Create a bucket with a soft delete policy
        request = testbench.common.FakeRequest(
            args={},
            data=json.dumps(
                {
                    "name": "sd-bucket-name",
                    "softDeletePolicy": {"retentionDurationSeconds": 7 * 24 * 60 * 60},
                }
            ),
        )
        sd_bucket, _ = gcs.bucket.Bucket.init(request, None)
        self.db.insert_bucket(sd_bucket, None)

        # Insert an object
        media = b"The quick brown fox jumps over the lazy dog"
        request = testbench.common.FakeRequest(
            args={"name": "object-to-restore"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, sd_bucket.metadata)
        self.db.insert_object("sd-bucket-name", blob, context=None)
        initial_generation = blob.metadata.generation

        # Soft delete the object
        self.db.delete_object("sd-bucket-name", "object-to-restore")

        # Restore the soft deleted object
        context = unittest.mock.Mock()
        response = self.grpc.RestoreObject(
            storage_pb2.RestoreObjectRequest(
                bucket="projects/_/buckets/sd-bucket-name",
                object="object-to-restore",
                generation=initial_generation,
            ),
            context,
        )
        context.abort.assert_not_called()
        self.assertIsNotNone(response)
        self.assertNotEqual(initial_generation, response.generation)

    def test_move_object(self):
        media = b"The quick brown fox jumps over the lazy dog"
        request = testbench.common.FakeRequest(
            args={"name": "object-to-move"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        context = unittest.mock.Mock()
        context.invocation_metadata = unittest.mock.MagicMock(return_value=dict())
        response = self.grpc.MoveObject(
            storage_pb2.MoveObjectRequest(
                bucket="projects/_/buckets/bucket-name",
                source_object="object-to-move",
                destination_object="destination-object-to-move",
            ),
            context=context,
        )
        context.abort.assert_not_called()
        self.assertIsNotNone(response)
        self.assertEqual(response.name, "destination-object-to-move")

    def test_rewrite_object(self):
        # We need a large enough payload to make sure the first rewrite does
        # not complete.  The minimum is 1 MiB
        media = b"The quick brown fox jumps over the lazy dog\n" * 1024 * 1024
        request = testbench.common.FakeRequest(
            args={"name": "test-source-object"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        done = False
        token = ""
        while not done:
            context = unittest.mock.Mock()
            context.invocation_metadata = unittest.mock.MagicMock(return_value=dict())
            response = self.grpc.RewriteObject(
                storage_pb2.RewriteObjectRequest(
                    destination_bucket="projects/_/buckets/bucket-name",
                    destination_name="object-name",
                    source_bucket="projects/_/buckets/bucket-name",
                    source_object="test-source-object",
                    rewrite_token=token,
                    max_bytes_rewritten_per_call=1024,
                ),
                context,
            )
            context.abort.assert_not_called()
            done = response.done
            token = response.rewrite_token
        self.assertTrue(done)
        self.assertEqual(token, "")
        self.assertEqual(response.resource.bucket, "projects/_/buckets/bucket-name")
        self.assertEqual(response.resource.name, "object-name")
        self.assertEqual(response.resource.size, len(media))

        # Verify the newly created object has the right contents
        context = unittest.mock.Mock()
        get = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            context,
        )
        self.assertEqual(get.bucket, "projects/_/buckets/bucket-name")
        self.assertEqual(get.name, "object-name")
        self.assertNotEqual(0, get.generation)
        self.assertEqual(get.size, len(media))

    def test_rewrite_object_with_destination(self):
        # A small payload works for this test
        media = b"The quick brown fox jumps over the lazy dog\n"
        request = testbench.common.FakeRequest(
            args={"name": "test-source-object"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        context = unittest.mock.Mock()
        context.invocation_metadata = unittest.mock.MagicMock(return_value=dict())
        response = self.grpc.RewriteObject(
            storage_pb2.RewriteObjectRequest(
                destination_bucket="projects/_/buckets/bucket-name",
                destination_name="object-name",
                source_bucket="projects/_/buckets/bucket-name",
                source_object="test-source-object",
                rewrite_token="",
                max_bytes_rewritten_per_call=1024,
                destination=storage_pb2.Object(cache_control="test-only-invalid"),
            ),
            context,
        )
        context.abort.assert_not_called()
        self.assertTrue(response.done)
        self.assertEqual(response.resource.bucket, "projects/_/buckets/bucket-name")
        self.assertEqual(response.resource.name, "object-name")
        self.assertEqual(response.resource.cache_control, "test-only-invalid")
        self.assertEqual(response.resource.size, len(media))

        # Verify the newly created object has the right contents
        context = unittest.mock.Mock()
        get = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            context,
        )
        self.assertEqual(get.bucket, "projects/_/buckets/bucket-name")
        self.assertEqual(get.name, "object-name")
        self.assertNotEqual(0, get.generation)
        self.assertEqual(get.size, len(media))

    def test_resumable_write(self):
        start = self.grpc.StartResumableWrite(
            storage_pb2.StartResumableWriteRequest(
                write_object_spec=storage_pb2.WriteObjectSpec(
                    resource=storage_pb2.Object(
                        name="object-name", bucket="projects/_/buckets/bucket-name"
                    )
                )
            ),
            context=self.mock_context(),
        )
        self.assertIsNotNone(start.upload_id)

        def streamer():
            media = TestGrpc._create_block(517 * 1024).encode("utf-8")
            step = 256 * 1024
            end = min(step, len(media))
            content = media[0:end]
            # The first message is special, it should have a an upload id.
            yield storage_pb2.WriteObjectRequest(
                upload_id=start.upload_id,
                write_offset=0,
                checksummed_data=storage_pb2.ChecksummedData(
                    content=content, crc32c=crc32c.crc32c(content)
                ),
                finish_write=(end == len(media)),
            )

            for offset in range(step, len(media), step):
                end = min(offset + step, len(media))
                content = media[offset:end]
                yield storage_pb2.WriteObjectRequest(
                    write_offset=offset,
                    checksummed_data=storage_pb2.ChecksummedData(
                        content=content, crc32c=crc32c.crc32c(content)
                    ),
                    finish_write=(end == len(media)),
                )

        write = self.grpc.WriteObject(streamer(), "fake-context")
        self.assertIsNotNone(write)
        self.assertIsNotNone(write.resource)
        blob = write.resource
        self.assertEqual(blob.name, "object-name", msg=write)
        self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")

    def test_resumable_resumes(self):
        start = self.grpc.StartResumableWrite(
            storage_pb2.StartResumableWriteRequest(
                write_object_spec=storage_pb2.WriteObjectSpec(
                    resource=storage_pb2.Object(
                        name="object-name", bucket="projects/_/buckets/bucket-name"
                    )
                )
            ),
            context=unittest.mock.MagicMock(),
        )
        self.assertIsNotNone(start.upload_id)

        QUANTUM = 256 * 1024
        media = TestGrpc._create_block(2 * QUANTUM + QUANTUM / 2).encode("utf-8")

        offset = 0
        content = media[0:QUANTUM]
        r1 = storage_pb2.WriteObjectRequest(
            upload_id=start.upload_id,
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=False,
        )
        write = self.grpc.WriteObject([r1], "fake-context")
        self.assertIsNotNone(write)
        self.assertEqual(write.persisted_size, QUANTUM)

        status = self.grpc.QueryWriteStatus(
            storage_pb2.QueryWriteStatusRequest(upload_id=start.upload_id),
            "fake-context",
        )
        self.assertEqual(status.persisted_size, QUANTUM)

        offset = QUANTUM
        content = media[QUANTUM : 2 * QUANTUM]
        r2 = storage_pb2.WriteObjectRequest(
            upload_id=start.upload_id,
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=False,
        )

        offset = 2 * QUANTUM
        content = media[2 * QUANTUM :]
        r3 = storage_pb2.WriteObjectRequest(
            write_offset=QUANTUM,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=True,
        )
        write = self.grpc.WriteObject([r2, r3], "fake-context")
        self.assertIsNotNone(write)
        blob = write.resource
        self.assertEqual(blob.name, "object-name")
        self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")

    def test_resumable_query_completed(self):
        start = self.grpc.StartResumableWrite(
            storage_pb2.StartResumableWriteRequest(
                write_object_spec=storage_pb2.WriteObjectSpec(
                    resource=storage_pb2.Object(
                        name="object-name", bucket="projects/_/buckets/bucket-name"
                    )
                )
            ),
            context=unittest.mock.MagicMock(),
        )
        self.assertIsNotNone(start.upload_id)

        QUANTUM = 256 * 1024
        media = TestGrpc._create_block(2 * QUANTUM).encode("utf-8")

        offset = 0
        content = media[0:QUANTUM]
        r1 = storage_pb2.WriteObjectRequest(
            upload_id=start.upload_id,
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=False,
        )

        offset = QUANTUM
        content = media[QUANTUM:]
        r2 = storage_pb2.WriteObjectRequest(
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=True,
        )
        write = self.grpc.WriteObject([r1, r2], "fake-context")
        self.assertIsNotNone(write)
        blob = write.resource
        self.assertEqual(blob.name, "object-name")
        self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")

        # If the application crashes before checkpointing the upload status, it
        # may query the upload status on restart.  The testbench should return
        # the full object metadata.

        status = self.grpc.QueryWriteStatus(
            storage_pb2.QueryWriteStatusRequest(upload_id=start.upload_id),
            "fake-context",
        )
        self.assertTrue(status.HasField("resource"))
        blob = status.resource
        self.assertEqual(blob.name, "object-name")
        self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")
        self.assertEqual(blob.size, len(media))

    def test_list_objects(self):
        names = ["a/test-0", "a/test-1", "a/b/test-0", "a/b/test-1", "c/test-0"]
        media = b"The quick brown fox jumps over the lazy dog"
        for name in names:
            request = testbench.common.FakeRequest(
                args={"name": name}, data=media, headers={}, environ={}
            )
            blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
            self.db.insert_object("bucket-name", blob, None)
        context = unittest.mock.Mock()
        response = self.grpc.ListObjects(
            storage_pb2.ListObjectsRequest(
                parent="projects/_/buckets/bucket-name",
                prefix="a/",
                delimiter="/",
            ),
            context,
        )
        self.assertEqual(response.prefixes, ["a/b/"])
        response_names = [o.name for o in response.objects]
        self.assertEqual(response_names, ["a/test-0", "a/test-1"])

    def test_list_objects_pagination_with_versions(self):
        for generation in [2, 1]:
            request = testbench.common.FakeRequest(
                args={"name": "object"}, data=b"data", headers={}, environ={}
            )
            blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
            blob.metadata.generation = generation
            self.db.insert_object("bucket-name", blob, None)

        request = storage_pb2.ListObjectsRequest(
            parent="projects/_/buckets/bucket-name", versions=True, page_size=1
        )
        first = self.grpc.ListObjects(request, self.mock_context())
        self.assertEqual([obj.generation for obj in first.objects], [1])
        self.assertTrue(first.next_page_token)

        request.page_token = first.next_page_token
        last = self.grpc.ListObjects(request, self.mock_context())
        self.assertEqual([obj.generation for obj in last.objects], [2])
        self.assertFalse(last.next_page_token)

    def test_list_objects_page_limit(self):
        items = [storage_pb2.Object(name=f"{i:04d}") for i in range(1001)]
        with unittest.mock.patch.object(
            self.db, "list_object", return_value=(items, [])
        ):
            for size in [0, 1001]:
                request = storage_pb2.ListObjectsRequest(
                    parent="projects/_/buckets/bucket-name", page_size=size
                )
                first = self.grpc.ListObjects(request, self.mock_context())
                self.assertEqual(len(first.objects), 1000)
                self.assertTrue(first.next_page_token)
                request.page_token = first.next_page_token
                last = self.grpc.ListObjects(request, self.mock_context())
                self.assertEqual(list(last.objects), items[-1:])
                self.assertFalse(last.next_page_token)

    def test_list_objects_invalid_pagination(self):
        for options in [
            {"page_size": -1},
            {"page_token": "!"},
            {"page_token": base64.urlsafe_b64encode(b"1:").decode()},
        ]:
            with self.subTest(options=options):
                context = self.mock_context()
                context.abort.side_effect = grpc.RpcError()
                request = storage_pb2.ListObjectsRequest(
                    parent="projects/_/buckets/bucket-name", **options
                )
                with self.assertRaises(grpc.RpcError):
                    self.grpc.ListObjects(request, context)
                context.abort.assert_called_once_with(
                    grpc.StatusCode.INVALID_ARGUMENT, unittest.mock.ANY
                )

    def test_list_objects_offsets(self):
        names = [
            "a/a/test-0",
            "a/b/test-1",
            "a/b/x/test-5",
            "a/b/x/test-6",
            "a/c/test-2",
            "a/d/test-3",
            "a/e/test-4",
        ]
        media = b"The quick brown fox jumps over the lazy dog"
        for name in names:
            request = testbench.common.FakeRequest(
                args={"name": name}, data=media, headers={}, environ={}
            )
            blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
            self.db.insert_object("bucket-name", blob, None)
        context = unittest.mock.Mock()
        response = self.grpc.ListObjects(
            storage_pb2.ListObjectsRequest(
                parent="projects/_/buckets/bucket-name",
                prefix="a/",
                lexicographic_start="a/b/",
                lexicographic_end="a/e/",
            ),
            context,
        )
        self.assertEqual(response.prefixes, [])
        response_names = [o.name for o in response.objects]
        self.assertEqual(
            response_names,
            [
                "a/b/test-1",
                "a/b/x/test-5",
                "a/b/x/test-6",
                "a/c/test-2",
                "a/d/test-3",
            ],
        )

    def test_list_objects_match_glob(self):
        names = [
            "a/a/1.txt",
            "a/b/1.py",
            "a/b/x/1.txt",
            "a/b/x/1.py",
            "a/c/1.txt",
            "a/d/1.py",
            "a/e/1.cc",
            "b/e/2.txt",
            "b/e/2.py",
        ]
        media = b"The quick brown fox jumps over the lazy dog"
        for name in names:
            request = testbench.common.FakeRequest(
                args={"name": name}, data=media, headers={}, environ={}
            )
            blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
            self.db.insert_object("bucket-name", blob, None)
        context = unittest.mock.Mock()
        response = self.grpc.ListObjects(
            storage_pb2.ListObjectsRequest(
                parent="projects/_/buckets/bucket-name",
                prefix="a/",
                match_glob="**/*.py",
            ),
            context,
        )
        self.assertEqual(response.prefixes, [])
        response_names = [o.name for o in response.objects]
        self.assertEqual(
            response_names,
            [
                "a/b/1.py",
                "a/b/x/1.py",
                "a/d/1.py",
            ],
        )

    def test_list_objects_trailing_delimiters(self):
        names = [
            "a/a/",
            "a/a/test-0",
            "a/b/",
            "a/b/test-1",
            "a/c/test-2",
            "a/test-3",
        ]
        media = b"The quick brown fox jumps over the lazy dog"
        for name in names:
            request = testbench.common.FakeRequest(
                args={"name": name}, data=media, headers={}, environ={}
            )
            blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
            self.db.insert_object("bucket-name", blob, None)
        cases = [
            {"include_trailing_delimiter": False, "expected": ["a/test-3"]},
            {
                "include_trailing_delimiter": True,
                "expected": ["a/a/", "a/b/", "a/test-3"],
            },
        ]
        for case in cases:
            context = unittest.mock.Mock()
            response = self.grpc.ListObjects(
                storage_pb2.ListObjectsRequest(
                    parent="projects/_/buckets/bucket-name",
                    prefix="a/",
                    delimiter="/",
                    include_trailing_delimiter=case["include_trailing_delimiter"],
                ),
                context,
            )
            self.assertEqual(response.prefixes, ["a/a/", "a/b/", "a/c/"])
            response_names = [o.name for o in response.objects]
            self.assertEqual(response_names, case["expected"], msg=case)

    def test_run(self):
        port, server = testbench.grpc_server.run(0, self.db)
        self.assertNotEqual(port, 0)
        self.assertIsNotNone(server)

        stub = storage_pb2_grpc.StorageStub(
            grpc.insecure_channel("localhost:%d" % port)
        )
        start = stub.StartResumableWrite(
            storage_pb2.StartResumableWriteRequest(
                write_object_spec=storage_pb2.WriteObjectSpec(
                    resource=storage_pb2.Object(
                        name="object-name", bucket="projects/_/buckets/bucket-name"
                    )
                )
            ),
        )
        self.assertIsNotNone(start.upload_id)
        self.assertNotEqual(start.upload_id, "")
        server.stop(grace=0)

    def test_run_bind_host(self):
        fake_server = unittest.mock.MagicMock()
        fake_server.add_insecure_port.return_value = 12345
        cases = [
            ({}, "localhost:0"),
            ({"host": "127.0.0.1"}, "127.0.0.1:0"),
            ({"host": "0.0.0.0"}, "0.0.0.0:0"),
            ({"host": "::1"}, "[::1]:0"),
            ({"host": "[::1]"}, "[::1]:0"),
        ]
        with unittest.mock.patch.object(grpc, "server", return_value=fake_server):
            for kwargs, expected_addr in cases:
                with self.subTest(kwargs=kwargs):
                    port, server = testbench.grpc_server.run(0, self.db, **kwargs)
                    self.assertEqual(port, 12345)
                    self.assertIs(server, fake_server)
                    fake_server.add_insecure_port.assert_called_with(expected_addr)

    def test_bidi_write_object_stall_cancelled_does_not_append(self):
        # A client that cancels a stalled BidiWriteObject stream and moves on
        # must not have the stalled data applied when the stall ends.
        self.db.insert_supported_methods(["storage.objects.insert"])
        retry_test = self.db.insert_retry_test(
            {"storage.objects.insert": ["stall-for-1s-after-0K"]}, transport="GRPC"
        )

        # Replace the stall with one that lasts until the server sees the
        # client cancel the RPC. A fixed-length stall is flaky on slow machines:
        # the stall can end before the cancellation arrives.
        contexts = []
        stall_done = threading.Event()
        original_stall = testbench.common.handle_stall_uploads_after_bytes

        def stall(*args, **kwargs):
            contexts.append(kwargs["context"])
            try:
                return original_stall(*args, **kwargs)
            finally:
                stall_done.set()

        def sleep_until_cancelled(unused_seconds):
            deadline = time.monotonic() + 10
            while contexts[-1].is_active() and time.monotonic() < deadline:
                threading.Event().wait(0.01)

        stall_patch = unittest.mock.patch.object(
            testbench.common, "handle_stall_uploads_after_bytes", stall
        )
        sleep_patch = unittest.mock.patch.object(
            testbench.common,
            "time",
            # Keep every other `time` attribute working.
            unittest.mock.Mock(wraps=time, sleep=sleep_until_cancelled),
        )
        stall_patch.start()
        sleep_patch.start()
        self.addCleanup(stall_patch.stop)
        self.addCleanup(sleep_patch.stop)

        port, server = testbench.grpc_server.run(0, self.db)
        self.addCleanup(server.stop, grace=0)
        stub = storage_pb2_grpc.StorageStub(
            grpc.insecure_channel("localhost:%d" % port)
        )
        start = stub.StartResumableWrite(
            storage_pb2.StartResumableWriteRequest(
                write_object_spec=storage_pb2.WriteObjectSpec(
                    resource=storage_pb2.Object(
                        name="object-name", bucket="projects/_/buckets/bucket-name"
                    )
                )
            ),
        )

        content = b"x" * 1024
        release = threading.Event()

        def requests():
            yield storage_pb2.BidiWriteObjectRequest(
                upload_id=start.upload_id,
                write_offset=0,
                checksummed_data=storage_pb2.ChecksummedData(
                    content=content, crc32c=crc32c.crc32c(content)
                ),
            )
            # Keep the stream open, like a client waiting on the stalled server.
            release.wait()

        call = stub.BidiWriteObject(
            requests(), metadata=(("x-retry-test-id", retry_test["id"]),)
        )
        self.addCleanup(release.set)

        # The server dequeues the instruction right before it stalls.
        deadline = time.monotonic() + 5
        while self.db.get_retry_test(retry_test["id"])["instructions"][
            "storage.objects.insert"
        ]:
            self.assertLess(time.monotonic(), deadline, "the server never stalled")
            time.sleep(0.01)
        call.cancel()
        release.set()

        # The stall ends only after the server sees the cancellation, so the
        # test does not depend on how fast the machine is.
        self.assertTrue(stall_done.wait(10), "the stall never ended")
        status = stub.QueryWriteStatus(
            storage_pb2.QueryWriteStatusRequest(upload_id=start.upload_id)
        )
        self.assertEqual(status.persisted_size, 0)

    def test_echo_metadata(self):
        port, server = testbench.grpc_server.run(0, self.db, echo_metadata=True)
        self.assertNotEqual(port, 0)
        self.assertIsNotNone(server)

        stub = storage_pb2_grpc.StorageStub(
            grpc.insecure_channel("localhost:%d" % port)
        )
        request = storage_pb2.GetBucketRequest(name="projects/_/buckets/bucket-name")
        response, call = stub.GetBucket.with_call(request, metadata=(("hdr1", "foo"),))
        self.assertIn(("x-req-hdr1", "foo"), call.initial_metadata())
        server.stop(grace=0)

    def test_bidi_write_object(self):
        # The code depends on `context.abort()` raising an exception.
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()

        QUANTUM = 256 * 1024
        media = TestGrpc._create_block(2 * QUANTUM + QUANTUM / 2).encode("utf-8")

        offset = 0
        content = media[0:QUANTUM]
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource={
                    "name": "object-name",
                    "bucket": "projects/_/buckets/bucket-name",
                },
            ),
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            flush=True,
            state_lookup=True,
            finish_write=False,
        )

        offset = QUANTUM
        content = media[QUANTUM : 2 * QUANTUM]
        r2 = storage_pb2.BidiWriteObjectRequest(
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            flush=True,
            state_lookup=True,
            finish_write=False,
        )

        offset = 2 * QUANTUM
        content = media[QUANTUM:]
        r3 = storage_pb2.BidiWriteObjectRequest(
            write_offset=QUANTUM,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=True,
        )
        streamer = self.grpc.BidiWriteObject([r1, r2, r3], context=context)
        responses = list(streamer)
        # We expect a total of 3 responses with state_lookup set to True.
        self.assertEqual(len(responses), 3)
        self.assertIsNotNone(responses[0].persisted_size)
        self.assertIsNotNone(responses[1].persisted_size)
        self.assertIsNotNone(responses[2].resource)
        blob = responses[2].resource
        self.assertEqual(blob.name, "object-name")
        self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")

    def test_bidi_write_object_resumable(self):
        # The code depends on `context.abort()` raising an exception.
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()

        start = self.grpc.StartResumableWrite(
            storage_pb2.StartResumableWriteRequest(
                write_object_spec=storage_pb2.WriteObjectSpec(
                    resource=storage_pb2.Object(
                        name="object-name", bucket="projects/_/buckets/bucket-name"
                    )
                )
            ),
            context=context,
        )
        self.assertIsNotNone(start.upload_id)

        QUANTUM = 256 * 1024
        media = TestGrpc._create_block(2 * QUANTUM + QUANTUM / 2).encode("utf-8")
        offset = 0
        content = media[0:QUANTUM]
        r1 = storage_pb2.BidiWriteObjectRequest(
            upload_id=start.upload_id,
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            flush=True,
            finish_write=False,
        )
        offset = QUANTUM
        content = media[QUANTUM : 2 * QUANTUM]
        r2 = storage_pb2.BidiWriteObjectRequest(
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            flush=True,
            state_lookup=True,
            finish_write=False,
        )
        streamer = self.grpc.BidiWriteObject([r1, r2], context=context)
        responses = list(streamer)
        # We only expect 1 response with r2 state_lookup set to True.
        self.assertEqual(len(responses), 1)
        self.assertIsNotNone(responses[0])
        self.assertEqual(responses[0].persisted_size, 2 * QUANTUM)

        status = self.grpc.QueryWriteStatus(
            storage_pb2.QueryWriteStatusRequest(upload_id=start.upload_id),
            context=context,
        )
        self.assertEqual(status.persisted_size, 2 * QUANTUM)

        offset = 2 * QUANTUM
        content = media[2 * QUANTUM :]
        r3 = storage_pb2.BidiWriteObjectRequest(
            upload_id=start.upload_id,
            write_offset=QUANTUM,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=True,
        )
        streamer = self.grpc.BidiWriteObject([r3], context=context)
        responses = list(streamer)
        self.assertEqual(len(responses), 1)
        blob = responses[0].resource
        self.assertEqual(blob.name, "object-name")
        self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")

    def test_bidi_write_object_appendable(self):
        # The code depends on `context.abort()` raising an exception.
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()

        QUANTUM = 256 * 1024
        media = TestGrpc._create_block(2 * QUANTUM + QUANTUM / 2).encode("utf-8")
        offset = 0
        content = media[0:QUANTUM]
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/bucket-name"
                ),
                appendable=True,
            ),
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            flush=True,
        )
        offset += QUANTUM
        content = media[offset : offset + QUANTUM]
        r2 = storage_pb2.BidiWriteObjectRequest(
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            flush=True,
            state_lookup=True,
        )
        streamer = self.grpc.BidiWriteObject([r1, r2], context=context)
        responses = list(streamer)
        # We expect 3 responses. One to the first request even though it
        # did not specify state_lookup, another to r2 with state_lookup set
        # to True, and a final one when the stream is closed.
        self.assertEqual(len(responses), 3)
        self.assertIsNotNone(responses[0])
        # For appendable objects, we expect the object metadata in the first
        # response rather than the persisted_size.
        self.assertEqual(responses[0].resource.size, QUANTUM)
        self.assertEqual(
            responses[0].resource.checksums.crc32c, crc32c.crc32c(media[0:QUANTUM])
        )
        self.assertFalse(responses[0].HasField("persisted_data_checksums"))
        self.assertEqual(responses[0].resource.bucket, "projects/_/buckets/bucket-name")
        self.assertEqual(responses[0].resource.name, "object-name")
        self.assertEqual(responses[1].persisted_size, 2 * QUANTUM)
        self.assertEqual(responses[2].persisted_size, 2 * QUANTUM)

        bucket = responses[0].resource.bucket
        name = responses[0].resource.name
        generation = responses[0].resource.generation
        write_handle = responses[0].write_handle

        offset += QUANTUM
        content = media[offset : offset + 1]
        r3 = storage_pb2.BidiWriteObjectRequest(
            append_object_spec=storage_pb2.AppendObjectSpec(
                bucket=bucket,
                object=name,
                generation=generation,
                write_handle=write_handle,
            ),
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            flush=True,
            state_lookup=True,
        )
        offset += 1
        content = media[offset:]
        r4 = storage_pb2.BidiWriteObjectRequest(
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            finish_write=True,
        )
        streamer = self.grpc.BidiWriteObject([r3, r4], context=context)
        responses = list(streamer)
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0].persisted_size, 2 * QUANTUM + 1)
        blob = responses[1].resource
        self.assertEqual(blob.size, len(media))
        self.assertEqual(blob.checksums.crc32c, crc32c.crc32c(media))
        self.assertEqual(blob.checksums.md5_hash, b"")
        self.assertEqual(blob.name, "object-name")
        self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")

    def test_bidi_write_object_appendable_already_finalized(self):
        # The code depends on `context.abort()` raising an exception.
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()

        self.grpc.CreateBucket(
            storage_pb2.CreateBucketRequest(
                parent="projects/test-project",
                bucket_id="test-bucket-name",
                bucket=storage_pb2.Bucket(),
            ),
            context,
        )
        media = b"single-message-appendable"
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/test-bucket-name"
                ),
                appendable=True,
            ),
            checksummed_data=storage_pb2.ChecksummedData(
                content=media, crc32c=crc32c.crc32c(media)
            ),
            finish_write=True,
        )
        streamer = self.grpc.BidiWriteObject([r1], context=context)
        responses = list(streamer)
        self.assertEqual(len(responses), 1)
        self.assertTrue(responses[0].resource.HasField("finalize_time"))
        self.assertNotEqual(0, responses[0].resource.generation)
        self.assertEqual(responses[0].resource.size, len(media))
        self.assertEqual(responses[0].resource.checksums.crc32c, crc32c.crc32c(media))
        self.assertEqual(responses[0].resource.checksums.md5_hash, b"")

        # Without a write handle this is a takeover, which fails.
        r2 = storage_pb2.BidiWriteObjectRequest(
            append_object_spec=storage_pb2.AppendObjectSpec(
                bucket="projects/_/buckets/test-bucket-name",
                object="object-name",
                generation=responses[0].resource.generation,
            ),
        )
        with self.assertRaises(grpc.RpcError):
            streamer = self.grpc.BidiWriteObject([r2], context=context)
            responses = list(streamer)
        context.abort.assert_called_once_with(
            grpc.StatusCode.FAILED_PRECONDITION,
            "Attempting to append to already-finalized object",
        )

    def test_bidi_write_object_appendable_replayed_finalize(self):
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        media = b"0123456789"
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/bucket-name"
                ),
                appendable=True,
            ),
            checksummed_data=storage_pb2.ChecksummedData(content=media),
            flush=True,
        )
        responses = list(self.grpc.BidiWriteObject([r1], context=context))
        generation = responses[0].resource.generation
        write_handle = responses[0].write_handle

        def resume(**kwargs):
            return storage_pb2.BidiWriteObjectRequest(
                append_object_spec=storage_pb2.AppendObjectSpec(
                    bucket="projects/_/buckets/bucket-name",
                    object="object-name",
                    generation=generation,
                    write_handle=write_handle,
                ),
                **kwargs,
            )

        responses = list(
            self.grpc.BidiWriteObject([resume(finish_write=True)], context)
        )
        finalized = responses[-1].resource
        self.assertTrue(finalized.HasField("finalize_time"))

        # Retrying the finalize, including already persisted data, succeeds.
        checksums = storage_pb2.ObjectChecksums(crc32c=crc32c.crc32c(media))
        retry = resume(
            write_offset=5,
            checksummed_data=storage_pb2.ChecksummedData(content=media[5:]),
        )
        finish = storage_pb2.BidiWriteObjectRequest(
            write_offset=10, finish_write=True, object_checksums=checksums
        )
        responses = list(self.grpc.BidiWriteObject([retry, finish], context))
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0].persisted_size, len(media))
        self.assertEqual(responses[1].resource, finalized)

        # The object is immutable.
        cases = [
            (
                resume(
                    write_offset=10,
                    checksummed_data=storage_pb2.ChecksummedData(content=b"a"),
                ),
                grpc.StatusCode.FAILED_PRECONDITION,
                "The upload is currently immutable",
            ),
            (
                resume(
                    write_offset=11,
                    checksummed_data=storage_pb2.ChecksummedData(content=b"a"),
                ),
                grpc.StatusCode.OUT_OF_RANGE,
                "Write request to appendable object at offset '11', which "
                "does not match the object's current size '10'.",
            ),
            (
                resume(
                    finish_write=True,
                    object_checksums=storage_pb2.ObjectChecksums(crc32c=1),
                ),
                grpc.StatusCode.INVALID_ARGUMENT,
                "Object crc32c mismatch: server computed: '%08x', "
                "client provided: '00000001'." % crc32c.crc32c(media),
            ),
        ]
        for request, code, message in cases:
            context.abort.reset_mock()
            with self.assertRaises(grpc.RpcError):
                list(self.grpc.BidiWriteObject([request], context))
            context.abort.assert_called_once()
            self.assertEqual(context.abort.call_args.args[0], code)
            self.assertIn(message, context.abort.call_args.args[1])

    def test_bidi_write_object_appendable_exact_write_offset(self):
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/bucket-name"
                ),
                appendable=True,
            ),
            checksummed_data=storage_pb2.ChecksummedData(content=b"0123"),
        )
        responses = list(self.grpc.BidiWriteObject([r1], context=context))
        generation = responses[0].resource.generation
        write_handle = responses[0].write_handle

        def append(offset, write_handle=None):
            return storage_pb2.BidiWriteObjectRequest(
                append_object_spec=storage_pb2.AppendObjectSpec(
                    bucket="projects/_/buckets/bucket-name",
                    object="object-name",
                    generation=generation,
                    write_handle=write_handle,
                ),
                write_offset=offset,
                checksummed_data=storage_pb2.ChecksummedData(content=b"23"),
            )

        # A takeover must write at the exact current size.
        with self.assertRaises(grpc.RpcError):
            list(self.grpc.BidiWriteObject([append(2)], context))
        context.abort.assert_called_once_with(
            grpc.StatusCode.OUT_OF_RANGE,
            "Write request to appendable object at offset '2', which does not "
            "match the object's current size '4'.",
        )
        # A takeover issues a new handle; resuming with it may repeat data.
        responses = list(self.grpc.BidiWriteObject([append(4)], context))
        write_handle = responses[0].write_handle
        responses = list(self.grpc.BidiWriteObject([append(4, write_handle)], context))
        self.assertEqual(responses[-1].persisted_size, 6)

    def test_bidi_write_object_appendable_live_generation_unfinalized(self):
        # The code depends on `context.abort()` raising an exception.
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()

        self.grpc.CreateBucket(
            storage_pb2.CreateBucketRequest(
                parent="projects/test-project",
                bucket_id="test-bucket-name",
                bucket=storage_pb2.Bucket(),
            ),
            context,
        )
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/test-bucket-name"
                ),
                appendable=True,
            ),
            state_lookup=True,
        )
        streamer = self.grpc.BidiWriteObject([r1], context=context)
        responses = list(streamer)
        # The first response and the response sent when the stream closes.
        self.assertEqual(len(responses), 2)
        self.assertFalse(responses[0].resource.HasField("finalize_time"))
        self.assertNotEqual(0, responses[0].resource.generation)

        r2 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/test-bucket-name"
                ),
                appendable=True,
            ),
            state_lookup=True,
        )

        with self.assertRaises(grpc.RpcError):
            streamer = self.grpc.BidiWriteObject([r2], context=context)
            responses = list(streamer)
        context.abort.assert_called_once_with(
            grpc.StatusCode.FAILED_PRECONDITION,
            "Attempting to overwrite an unfinalized object",
        )

    def test_bidi_write_object_appendable_live_generation_finalized(self):
        # The code depends on `context.abort()` raising an exception.
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()

        self.grpc.CreateBucket(
            storage_pb2.CreateBucketRequest(
                parent="projects/test-project",
                bucket_id="test-bucket-name",
                bucket=storage_pb2.Bucket(),
            ),
            context,
        )
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/test-bucket-name"
                ),
                appendable=True,
            ),
            finish_write=True,
        )
        streamer = self.grpc.BidiWriteObject([r1], context=context)
        responses = list(streamer)
        self.assertEqual(len(responses), 1)
        self.assertTrue(responses[0].resource.HasField("finalize_time"))
        self.assertNotEqual(0, responses[0].resource.generation)

        r2 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/test-bucket-name"
                ),
                appendable=True,
            ),
            state_lookup=True,
        )
        streamer = self.grpc.BidiWriteObject([r2], context=context)
        responses2 = list(streamer)
        self.assertEqual(len(responses2), 2)
        self.assertFalse(responses2[0].resource.HasField("finalize_time"))
        self.assertNotEqual(
            responses[0].resource.generation, responses2[0].resource.generation
        )

    def test_bidi_write_object_appendable_unfinalized_persisted_media_size(self):
        context = self.mock_context()
        QUANTUM = 256 * 1024
        media = TestGrpc._create_block(2 * QUANTUM).encode("utf-8")
        offset = 0
        content = media[0:QUANTUM]
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/bucket-name"
                ),
                appendable=True,
            ),
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            flush=True,
            finish_write=False,
        )
        offset += QUANTUM
        content = media[offset:]
        r2 = storage_pb2.BidiWriteObjectRequest(
            write_offset=offset,
            checksummed_data=storage_pb2.ChecksummedData(
                content=content, crc32c=crc32c.crc32c(content)
            ),
            flush=True,
            state_lookup=True,
            finish_write=False,
        )
        streamer = self.grpc.BidiWriteObject([r1, r2], context=context)
        list(streamer)

        # For unfinalized appendable objects, we can still read back the object from
        # the testbench database with the correct persisted size and media content.
        # Note that this can only happen within the same testbench instance.
        response = self.grpc.ReadObject(
            storage_pb2.ReadObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            "fake-context",
        )
        chunks = [r for r in response]
        self.assertEqual(
            [len(media)], [len(c.checksummed_data.content) for c in chunks]
        )
        self.assertEqual(
            crc32c.crc32c(media),
            crc32c.crc32c(b"".join([c.checksummed_data.content for c in chunks])),
        )
        self.assertEqual(
            [crc32c.crc32c(media)], [c.metadata.checksums.crc32c for c in chunks]
        )

    def test_bidi_write_object_appendable_flush_and_state_lookup(self):
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        media = TestGrpc._create_block(3 * 1024).encode("utf-8")

        def data_request(offset, size, **kwargs):
            content = media[offset : offset + size]
            return storage_pb2.BidiWriteObjectRequest(
                write_offset=offset,
                checksummed_data=storage_pb2.ChecksummedData(
                    content=content, crc32c=crc32c.crc32c(content)
                ),
                **kwargs,
            )

        def object_size():
            return self.grpc.GetObject(
                storage_pb2.GetObjectRequest(
                    bucket="projects/_/buckets/bucket-name", object="object-name"
                ),
                context,
            ).size

        def requests():
            r1 = data_request(0, 1024)
            r1.write_object_spec.resource.name = "object-name"
            r1.write_object_spec.resource.bucket = "projects/_/buckets/bucket-name"
            r1.write_object_spec.appendable = True
            yield r1
            # Written data is not persisted until it is flushed.
            yield data_request(1024, 1024, state_lookup=True)
            self.assertEqual(object_size(), 0)
            # A flush without a state lookup produces no response.
            yield data_request(2048, 1024, flush=True)
            self.assertEqual(object_size(), 3 * 1024)
            yield storage_pb2.BidiWriteObjectRequest(state_lookup=True)

        responses = list(self.grpc.BidiWriteObject(requests(), context=context))
        self.assertEqual(
            [r.WhichOneof("write_status") for r in responses],
            ["resource", "persisted_size", "persisted_size", "persisted_size"],
        )
        self.assertEqual(responses[0].resource.size, 0)
        self.assertEqual(responses[1].persisted_size, 0)
        self.assertEqual(
            responses[1].persisted_data_checksums.crc32c, crc32c.crc32c(b"")
        )
        self.assertEqual(responses[2].persisted_size, 3 * 1024)
        self.assertEqual(
            responses[2].persisted_data_checksums.crc32c, crc32c.crc32c(media)
        )
        # The final response is sent when the client closes the stream.
        self.assertEqual(responses[3].persisted_size, 3 * 1024)

    def test_bidi_write_object_appendable_close_persists_data(self):
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        media = TestGrpc._create_block(2 * 1024).encode("utf-8")
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/bucket-name"
                ),
                appendable=True,
            ),
            checksummed_data=storage_pb2.ChecksummedData(content=media),
        )
        responses = list(self.grpc.BidiWriteObject([r1], context=context))
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0].resource.size, 0)
        self.assertEqual(responses[1].persisted_size, len(media))
        blob = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            context,
        )
        self.assertEqual(blob.size, len(media))
        self.assertEqual(blob.checksums.crc32c, crc32c.crc32c(media))
        self.assertEqual(blob.checksums.md5_hash, b"")

        # An aborted stream also persists unflushed data already written on it
        # without needing another BidiWriteObject stream to open the object.
        extra = b"extra-bytes"
        r2 = storage_pb2.BidiWriteObjectRequest(
            append_object_spec=storage_pb2.AppendObjectSpec(
                bucket=responses[0].resource.bucket,
                object=responses[0].resource.name,
                generation=responses[0].resource.generation,
                write_handle=responses[0].write_handle,
            ),
            write_offset=len(media),
            checksummed_data=storage_pb2.ChecksummedData(content=extra),
        )
        r3_bad_offset = storage_pb2.BidiWriteObjectRequest(
            write_offset=len(media) + len(extra) + 100,
            checksummed_data=storage_pb2.ChecksummedData(content=b"x"),
        )
        with self.assertRaises(grpc.RpcError):
            list(self.grpc.BidiWriteObject([r2, r3_bad_offset], context=context))
        blob = self.grpc.GetObject(
            storage_pb2.GetObjectRequest(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            ),
            self.mock_context(),
        )
        self.assertEqual(blob.size, len(media) + len(extra))
        self.assertEqual(blob.checksums.crc32c, crc32c.crc32c(media + extra))

    def test_bidi_write_object_appendable_takeover(self):
        # The code depends on `context.abort()` raising an exception.
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        media = b"takeover-data"

        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    bucket="projects/_/buckets/bucket-name",
                    name="object-name",
                ),
                appendable=True,
            ),
            checksummed_data=storage_pb2.ChecksummedData(
                content=media, crc32c=crc32c.crc32c(media)
            ),
            finish_write=False,
        )
        streamer = self.grpc.BidiWriteObject([r1], context=context)
        responses = list(streamer)
        self.assertEqual(len(responses), 2)
        first_handle = responses[0].write_handle.handle
        self.assertGreater(len(first_handle), 0)

        # no write handle - this is a takeover
        r2 = storage_pb2.BidiWriteObjectRequest(
            append_object_spec=storage_pb2.AppendObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
                generation=responses[0].resource.generation,
            ),
        )
        streamer = self.grpc.BidiWriteObject([r2], context=context)
        responses = list(streamer)
        self.assertEqual(len(responses), 2)
        self.assertGreater(len(responses[0].write_handle.handle), 0)
        self.assertNotEqual(responses[0].write_handle.handle, first_handle)
        self.assertEqual(responses[0].resource.size, len(media))
        self.assertEqual(responses[0].resource.checksums.crc32c, crc32c.crc32c(media))
        self.assertEqual(responses[0].resource.checksums.md5_hash, b"")
        self.assertFalse(responses[0].HasField("persisted_data_checksums"))
        self.assertEqual(responses[1].persisted_size, len(media))

    def test_bidi_write_object_appendable_write_handle(self):
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        handles = {}
        for name in ["object-name", "other-object"]:
            r1 = storage_pb2.BidiWriteObjectRequest(
                write_object_spec=storage_pb2.WriteObjectSpec(
                    resource=storage_pb2.Object(
                        name=name, bucket="projects/_/buckets/bucket-name"
                    ),
                    appendable=True,
                ),
            )
            responses = list(self.grpc.BidiWriteObject([r1], context=context))
            handles[name] = responses[0]
        generation = handles["object-name"].resource.generation
        other_handle = handles["other-object"].write_handle

        def append_spec(write_handle, generation=generation):
            return storage_pb2.BidiWriteObjectRequest(
                append_object_spec=storage_pb2.AppendObjectSpec(
                    bucket="projects/_/buckets/bucket-name",
                    object="object-name",
                    generation=generation,
                    write_handle=write_handle,
                ),
            )

        # A takeover (no write handle) issues a new, opaque handle.
        responses = list(self.grpc.BidiWriteObject([append_spec(None)], context))
        handle = responses[0].write_handle
        self.assertNotEqual(handle.handle, b"2")
        self.assertIsNotNone(gcs.upload.parse_write_handle(handle.handle))

        # Resuming with the current handle succeeds.
        responses = list(self.grpc.BidiWriteObject([append_spec(handle)], context))
        self.assertEqual(responses[0].WhichOneof("write_status"), "persisted_size")

        invalid_handles = [
            storage_pb2.BidiWriteHandle(handle=b"2"),
            storage_pb2.BidiWriteHandle(handle=handle.handle[:-4] + b"AAAA"),
            other_handle,
        ]
        for invalid in invalid_handles:
            context.abort.reset_mock()
            with self.assertRaises(grpc.RpcError):
                list(self.grpc.BidiWriteObject([append_spec(invalid)], context))
            context.abort.assert_called_once_with(
                grpc.StatusCode.INVALID_ARGUMENT,
                "Invalid 'write_handle' on the first request.",
            )
        context.abort.reset_mock()
        with self.assertRaises(grpc.RpcError):
            list(
                self.grpc.BidiWriteObject(
                    [append_spec(handle, generation=generation + 1)], context
                )
            )
        context.abort.assert_called_once_with(
            grpc.StatusCode.INVALID_ARGUMENT,
            "Invalid 'write_handle' on the first request.",
        )

        # After another takeover the old handle is fenced.
        list(self.grpc.BidiWriteObject([append_spec(None)], context))
        context.abort.reset_mock()
        with self.assertRaises(grpc.RpcError):
            list(self.grpc.BidiWriteObject([append_spec(handle)], context))
        context.abort.assert_called_once_with(
            grpc.StatusCode.FAILED_PRECONDITION,
            "A different writer has become the exclusive writer of this object.",
        )

    def test_bidi_write_object_no_requests(self):
        # The code depends on `context.abort()` raising an exception.
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        with self.assertRaises(grpc.RpcError):
            streamer = self.grpc.BidiWriteObject([], context=context)
            responses = list(streamer)

    def test_bidi_read_object(self):
        # Create object in database to read.
        media = TestGrpc._create_block(5 * 1024 * 1024).encode("utf-8")
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        # Test n ranges in 1 stream, where n=2.
        offset_1 = 0
        length_1 = 2 * 1024 * 1024
        read_id_1 = int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000)
        offset_2 = 3 * 1024 * 1024
        length_2 = 2 * 1024 * 1024
        read_id_2 = read_id_1 + 1

        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
            ),
            read_ranges=[
                storage_pb2.ReadRange(
                    read_offset=offset_1,
                    read_length=length_1,
                    read_id=read_id_1,
                ),
                storage_pb2.ReadRange(
                    read_offset=offset_2,
                    read_length=length_2,
                    read_id=read_id_2,
                ),
            ],
        )

        streamer = self.grpc.BidiReadObject([r1], context=self.mock_context())
        returned_by_readid = {
            read_id_1: offset_1,
            read_id_2: offset_2,
        }
        for resp in streamer:
            for range in resp.object_data_ranges:
                read_id = range.read_range.read_id
                offset = range.read_range.read_offset
                self.assertEqual(returned_by_readid[read_id], offset)

                data = range.checksummed_data
                self.assertEqual(crc32c.crc32c(data.content), data.crc32c)
                returned_by_readid[read_id] += len(data.content)

        self.assertEqual(returned_by_readid[read_id_1], offset_1 + length_1)
        self.assertEqual(returned_by_readid[read_id_2], offset_2 + length_2)

    def test_bidi_read_object_not_found(self):
        # Test BidiReadObject with non-existent object.
        nonexistent_object_name = "object-name2"
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object=nonexistent_object_name,
            ),
            read_ranges=[],
        )
        # The code depends on `context.abort()` raising an exception.
        context = unittest.mock.Mock()
        context.abort = unittest.mock.MagicMock()
        context.abort.side_effect = grpc.RpcError()
        with self.assertRaises(grpc.RpcError):
            streamer = self.grpc.BidiReadObject([r1], context=context)
            list(streamer)
        context.abort.assert_called_once_with(
            grpc.StatusCode.NOT_FOUND, unittest.mock.ANY
        )

        # Test BidiReadObject with invalid object generation.
        # Create object in database to read.
        media = TestGrpc._create_block(1024 * 1024).encode("utf-8")
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)
        obj = self.db.get_object("bucket-name", "object-name", None)
        invalid_generation = obj.metadata.generation + 1
        r2 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
                generation=invalid_generation,
            ),
            read_ranges=[],
        )
        # The code depends on `context.abort()` raising an exception.
        context = unittest.mock.Mock()
        context.abort = unittest.mock.MagicMock()
        context.abort.side_effect = grpc.RpcError()
        with self.assertRaises(grpc.RpcError):
            streamer = self.grpc.BidiReadObject([r2], context=context)
            list(streamer)
        context.abort.assert_called_once_with(
            grpc.StatusCode.NOT_FOUND, unittest.mock.ANY
        )

    def test_bidi_read_object_generation_precondition_failed(self):
        # Create object in database to read.
        media = TestGrpc._create_block(1024 * 1024).encode("utf-8")
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        # Test BidiReadObject with invalid object generation match precondition.
        invalid_generation_match = 0
        offset_1 = 0
        length_1 = 1024
        read_id_1 = int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000)
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
                if_generation_match=invalid_generation_match,
            ),
            read_ranges=[
                storage_pb2.ReadRange(
                    read_offset=offset_1,
                    read_length=length_1,
                    read_id=read_id_1,
                ),
            ],
        )
        # The code depends on `context.abort()` raising an exception.
        context = unittest.mock.Mock()
        context.abort = unittest.mock.MagicMock()
        context.abort.side_effect = grpc.RpcError()
        with self.assertRaises(grpc.RpcError):
            streamer = self.grpc.BidiReadObject([r1], context=context)
            list(streamer)
        context.abort.assert_called_once_with(
            grpc.StatusCode.FAILED_PRECONDITION, unittest.mock.ANY
        )

    def test_bidi_read_object_interleaves_responses(self):
        # This lets the test pass in a reasonale amount of time - otherwise the
        # test harness prints a _lot_ to stdout.
        OLD_CHUNK = storage_pb2.ServiceConstants.Values.MAX_READ_CHUNK_BYTES
        try:
            CHUNK = 100
            storage_pb2.ServiceConstants.Values.MAX_READ_CHUNK_BYTES = CHUNK
            # 100 ranges of 2 chunks each. Empirically, that makes this test
            # flake fewer than 1 in 10,000 runs.
            media = TestGrpc._create_block(100 * 2 * CHUNK).encode("utf-8")
            request = testbench.common.FakeRequest(
                args={"name": f"object-name"}, data=media, headers={}, environ={}
            )
            blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
            self.db.insert_object("bucket-name", blob, None)

            def make_2_chunk_range(i):
                return storage_pb2.ReadRange(
                    read_offset=2 * CHUNK * i,
                    read_length=2 * CHUNK,
                    read_id=i,
                )

            first_read_ranges = [make_2_chunk_range(i) for i in range(50)]
            second_read_ranges = [make_2_chunk_range(i) for i in range(50, 100)]

            r1 = storage_pb2.BidiReadObjectRequest(
                read_object_spec=storage_pb2.BidiReadObjectSpec(
                    bucket="projects/_/buckets/bucket-name",
                    object="object-name",
                ),
                read_ranges=first_read_ranges,
            )
            r2 = storage_pb2.BidiReadObjectRequest(
                read_ranges=second_read_ranges,
            )

            def response_to_ranges(resp):
                return [
                    (range.read_range.read_id, range.read_range.read_offset)
                    for range in resp.object_data_ranges
                ]

            streamer = self.grpc.BidiReadObject([r1, r2], context=self.mock_context())
            response_ranges = [response_to_ranges(resp) for resp in list(streamer)]
            self.assertNotEqual(sorted(response_ranges), response_ranges)
        finally:
            storage_pb2.ServiceConstants.Values.MAX_READ_CHUNK_BYTES = OLD_CHUNK

    def test_bidi_read_no_messages_sent(self):
        streamer = self.grpc.BidiReadObject([], context=self.mock_context())
        self.assertEqual(len(list(streamer)), 0)  # No responses, does not raise

    def _insert_object_for_range_end(self, name, size):
        media = bytes(i % 251 for i in range(size))
        request = testbench.common.FakeRequest(
            args={"name": name}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)
        return len(media)

    def _range_data_by_read_id(self, name, ranges):
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name", object=name
            ),
            read_ranges=ranges,
        )
        streamer = self.grpc.BidiReadObject([r1], context=self.mock_context())
        result = {}
        for resp in streamer:
            for data in resp.object_data_ranges:
                result.setdefault(data.read_range.read_id, []).append(
                    (
                        data.read_range.read_offset,
                        len(data.checksummed_data.content),
                        data.range_end,
                    )
                )
        return result

    def test_bidi_read_object_single_range_end_per_range(self):
        OLD_CHUNK = storage_pb2.ServiceConstants.Values.MAX_READ_CHUNK_BYTES
        try:
            storage_pb2.ServiceConstants.Values.MAX_READ_CHUNK_BYTES = 100
            size = self._insert_object_for_range_end("object-name", 250)
            chunks = self._range_data_by_read_id(
                "object-name",
                [
                    storage_pb2.ReadRange(read_offset=0, read_length=10, read_id=1),
                    storage_pb2.ReadRange(read_offset=0, read_length=0, read_id=2),
                    storage_pb2.ReadRange(read_offset=-50, read_length=0, read_id=3),
                ],
            )
            # A range that fits in one chunk returns exactly one chunk.
            self.assertEqual(chunks[1], [(0, 10, True)])
            # A full read returns 100 + 100 + 50 bytes, `range_end` only on
            # the last chunk, and no trailing empty chunk.
            self.assertEqual(
                chunks[2], [(0, 100, False), (100, 100, False), (200, 50, True)]
            )
            self.assertEqual(chunks[3], [(size - 50, 50, True)])
        finally:
            storage_pb2.ServiceConstants.Values.MAX_READ_CHUNK_BYTES = OLD_CHUNK

    def test_bidi_read_object_many_ranges_one_range_end_each(self):
        self._insert_object_for_range_end("object-name", 1024)
        chunks = self._range_data_by_read_id(
            "object-name",
            [
                storage_pb2.ReadRange(read_offset=i, read_length=1, read_id=i + 1)
                for i in range(150)
            ],
        )
        self.assertEqual(len(chunks), 150)
        for read_id, items in chunks.items():
            self.assertEqual(items, [(read_id - 1, 1, True)], msg=f"{read_id=}")

    def _bidi_write_appendable(self, requests):
        return list(self.grpc.BidiWriteObject(requests, context=self.mock_context()))

    def test_bidi_read_object_tails_appendable_object(self):
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/bucket-name"
                ),
                appendable=True,
            ),
            checksummed_data=storage_pb2.ChecksummedData(
                content=b"abc", crc32c=crc32c.crc32c(b"abc")
            ),
            flush=True,
        )
        first = self._bidi_write_appendable([r1])[0]

        def append(offset, content, finish_write=False):
            self._bidi_write_appendable(
                [
                    storage_pb2.BidiWriteObjectRequest(
                        append_object_spec=storage_pb2.AppendObjectSpec(
                            bucket=first.resource.bucket,
                            object=first.resource.name,
                            generation=first.resource.generation,
                            write_handle=first.write_handle,
                        ),
                        write_offset=offset,
                        checksummed_data=storage_pb2.ChecksummedData(
                            content=content, crc32c=crc32c.crc32c(content)
                        ),
                        flush=True,
                        state_lookup=True,
                        finish_write=finish_write,
                    )
                ]
            )

        def full_range(read_id):
            return storage_pb2.BidiReadObjectRequest(
                read_ranges=[storage_pb2.ReadRange(read_id=read_id)]
            )

        def requests():
            yield storage_pb2.BidiReadObjectRequest(
                read_object_spec=storage_pb2.BidiReadObjectSpec(
                    bucket="projects/_/buckets/bucket-name", object="object-name"
                ),
                read_ranges=[storage_pb2.ReadRange(read_id=1)],
            )
            # Append while the read stream is open; new ranges see the data.
            append(3, b"defg")
            yield full_range(2)
            yield storage_pb2.BidiReadObjectRequest(
                read_ranges=[storage_pb2.ReadRange(read_offset=5, read_id=3)]
            )
            append(7, b"hi", finish_write=True)
            yield full_range(4)
            # Once finalization has been observed, later ranges reuse the
            # finalized snapshot without re-reading from the database.
            yield full_range(5)

        data = {}
        with unittest.mock.patch.object(
            self.db, "get_object", wraps=self.db.get_object
        ) as get_object:
            for resp in self.grpc.BidiReadObject(
                requests(), context=self.mock_context()
            ):
                for r in resp.object_data_ranges:
                    data.setdefault(r.read_range.read_id, b"")
                    data[r.read_range.read_id] += r.checksummed_data.content
        self.assertEqual(
            data,
            {
                1: b"abc",
                2: b"abcdefg",
                3: b"fg",
                4: b"abcdefghi",
                5: b"abcdefghi",
            },
        )
        # 1 on open + 4 ranges before finalization is observed (ranges 1..4)
        # + 1 inside `append` (which calls `get_object` twice across 2 appends).
        # Specifically, range 5 does not call `get_object`:
        read_gets = [
            call
            for call in get_object.call_args_list
            if call.kwargs.get("generation") == first.resource.generation
            and "preconditions" not in call.kwargs
        ]
        self.assertEqual(len(read_gets), 4)

    def test_bidi_read_object_finalized_object_is_not_reread(self):
        self._insert_object_for_range_end("object-name", 100)
        with unittest.mock.patch.object(
            self.db, "get_object", wraps=self.db.get_object
        ) as get_object:
            chunks = self._range_data_by_read_id(
                "object-name",
                [storage_pb2.ReadRange(read_id=i) for i in range(1, 4)],
            )
        self.assertEqual(len(chunks), 3)
        # Only the open reads the object; finalized objects never change.
        self.assertEqual(get_object.call_count, 1)

    def test_bidi_read_object_appendable_object_rereads_per_range(self):
        r1 = storage_pb2.BidiWriteObjectRequest(
            write_object_spec=storage_pb2.WriteObjectSpec(
                resource=storage_pb2.Object(
                    name="object-name", bucket="projects/_/buckets/bucket-name"
                ),
                appendable=True,
            ),
            checksummed_data=storage_pb2.ChecksummedData(
                content=b"abc", crc32c=crc32c.crc32c(b"abc")
            ),
            flush=True,
        )
        self._bidi_write_appendable([r1])
        with unittest.mock.patch.object(
            self.db, "get_object", wraps=self.db.get_object
        ) as get_object:
            chunks = self._range_data_by_read_id(
                "object-name",
                [storage_pb2.ReadRange(read_id=i) for i in range(1, 4)],
            )
        self.assertEqual(chunks, {i: [(0, 3, True)] for i in range(1, 4)})
        self.assertEqual(get_object.call_count, 4)

    def _bidi_read_abort(self, requests):
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        responses = []
        with self.assertRaises(grpc.RpcError):
            for resp in self.grpc.BidiReadObject(iter(requests), context=context):
                responses.append(resp)
        context.abort.assert_called_once()
        return context.abort.call_args.args, responses

    def test_bidi_read_object_invalid_first_message(self):
        self._insert_object_for_range_end("object-name", 10)
        cases = [
            (
                storage_pb2.BidiReadObjectRequest(
                    read_ranges=[storage_pb2.ReadRange(read_id=1)]
                ),
                "The 'read_object_spec' must be specified on the first request.",
            ),
            (
                storage_pb2.BidiReadObjectRequest(
                    read_object_spec=storage_pb2.BidiReadObjectSpec(
                        object="object-name"
                    )
                ),
                "Field `read_object_spec.bucket` is required.",
            ),
            (
                storage_pb2.BidiReadObjectRequest(
                    read_object_spec=storage_pb2.BidiReadObjectSpec(
                        bucket="projects/_/buckets/bucket-name"
                    )
                ),
                "Field `read_object_spec.object` is required.",
            ),
            (
                storage_pb2.BidiReadObjectRequest(
                    read_object_spec=storage_pb2.BidiReadObjectSpec(
                        bucket="bucket-name", object="object-name"
                    )
                ),
                "Invalid bucket name 'bucket-name'.",
            ),
            (
                storage_pb2.BidiReadObjectRequest(
                    read_object_spec=storage_pb2.BidiReadObjectSpec(
                        bucket="projects/_/buckets/", object="object-name"
                    )
                ),
                "Invalid bucket name 'projects/_/buckets/'.",
            ),
            (
                storage_pb2.BidiReadObjectRequest(
                    read_object_spec=storage_pb2.BidiReadObjectSpec(
                        bucket="projects/_/buckets/a/b", object="object-name"
                    )
                ),
                "Invalid bucket name 'projects/_/buckets/a/b'.",
            ),
        ]
        for request, message in cases:
            args, responses = self._bidi_read_abort([request])
            self.assertEqual(
                args, (grpc.StatusCode.INVALID_ARGUMENT, message), msg=message
            )
            self.assertEqual(responses, [], msg=message)

    def test_bidi_read_object_spec_on_later_message(self):
        self._insert_object_for_range_end("object-name", 10)
        spec = storage_pb2.BidiReadObjectSpec(
            bucket="projects/_/buckets/bucket-name", object="object-name"
        )
        args, responses = self._bidi_read_abort(
            [
                storage_pb2.BidiReadObjectRequest(
                    read_object_spec=spec,
                    read_ranges=[storage_pb2.ReadRange(read_id=1)],
                ),
                storage_pb2.BidiReadObjectRequest(
                    read_object_spec=spec,
                    read_ranges=[storage_pb2.ReadRange(read_id=2)],
                ),
            ]
        )
        self.assertEqual(
            args,
            (
                grpc.StatusCode.INVALID_ARGUMENT,
                "The 'read_object_spec' must only be specified on the first request.",
            ),
        )
        # The first range is served; the second is not.
        read_ids = [
            r.read_range.read_id for resp in responses for r in resp.object_data_ranges
        ]
        self.assertEqual(read_ids, [1])

    def _strict_servicer_with_rapid_bucket(self):
        request = testbench.common.FakeRequest(
            args={},
            data=json.dumps({"name": "rapid-bucket", "storageClass": "RAPID"}),
        )
        bucket, _ = gcs.bucket.Bucket.init(request, None)
        self.db.insert_bucket(bucket, None)
        for name in ("bucket-name", "rapid-bucket"):
            blob, _ = gcs.object.Object.init_media(
                testbench.common.FakeRequest(
                    args={"name": "object-name"},
                    data=b"0123456789",
                    headers={},
                    environ={},
                ),
                self.db.get_bucket(name, None).metadata,
            )
            self.db.insert_object(name, blob, None)
        return testbench.grpc_server.StorageServicer(self.db, strict_bucket_modes=True)

    def _strict_read(self, servicer, bucket, request_params=None, **spec_args):
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        metadata = ()
        if request_params is not None:
            metadata = (("x-goog-request-params", request_params),)
        context.invocation_metadata = unittest.mock.Mock(return_value=metadata)
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket=f"projects/_/buckets/{bucket}", object="object-name", **spec_args
            ),
            read_ranges=[storage_pb2.ReadRange(read_id=1)],
        )
        return list(servicer.BidiReadObject([r1], context=context)), context

    def test_bidi_read_object_strict_standard_bucket_request_params(self):
        servicer = self._strict_servicer_with_rapid_bucket()
        # A matching bucket (URL-encoded or not) is accepted.
        for params in (
            "bucket=projects/_/buckets/bucket-name",
            "bucket=projects%2F_%2Fbuckets%2Fbucket-name&routing_token=t",
        ):
            responses, context = self._strict_read(
                servicer, "bucket-name", request_params=params
            )
            context.abort.assert_not_called()
            self.assertEqual(
                responses[0].object_data_ranges[0].checksummed_data.content,
                b"0123456789",
            )

    def test_bidi_read_object_strict_standard_bucket_request_params_messages(self):
        servicer = self._strict_servicer_with_rapid_bucket()
        _, context = self._strict_read_abort(servicer, None)
        self.assertEqual(
            context.abort.call_args.args,
            (
                grpc.StatusCode.INVALID_ARGUMENT,
                "An x-goog-request-params request metadata property must be "
                "provided for this request.",
            ),
        )
        _, context = self._strict_read_abort(
            servicer, "bucket=projects/_/buckets/other"
        )
        self.assertEqual(
            context.abort.call_args.args[0], grpc.StatusCode.INVALID_ARGUMENT
        )
        self.assertIn(
            "Request bucket was 'projects/_/buckets/bucket-name' but "
            "x-goog-request-params specified 'projects/_/buckets/other'.",
            context.abort.call_args.args[1],
        )

    def _strict_read_abort(self, servicer, params):
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        context.invocation_metadata = unittest.mock.Mock(
            return_value=(
                () if params is None else (("x-goog-request-params", params),)
            )
        )
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name", object="object-name"
            )
        )
        with self.assertRaises(grpc.RpcError):
            list(servicer.BidiReadObject([r1], context=context))
        return None, context

    def test_bidi_read_object_strict_standard_bucket_has_no_read_handle(self):
        servicer = self._strict_servicer_with_rapid_bucket()
        params = "bucket=projects/_/buckets/bucket-name"
        responses, _ = self._strict_read(servicer, "bucket-name", params)
        self.assertTrue(responses[0].HasField("metadata"))
        self.assertFalse(responses[0].HasField("read_handle"))
        # A read handle issued for a RAPID bucket is ignored on standard
        # buckets: the object is looked up and metadata is returned.
        rapid, _ = self._strict_read(servicer, "rapid-bucket")
        self.assertTrue(rapid[0].HasField("read_handle"))
        responses, _ = self._strict_read(
            servicer, "bucket-name", params, read_handle=rapid[0].read_handle
        )
        self.assertTrue(responses[0].HasField("metadata"))

    def test_bidi_read_object_strict_rapid_bucket(self):
        servicer = self._strict_servicer_with_rapid_bucket()
        # No x-goog-request-params needed; read handles are used.
        first, context = self._strict_read(servicer, "rapid-bucket")
        context.abort.assert_not_called()
        self.assertTrue(first[0].HasField("read_handle"))
        again, _ = self._strict_read(
            servicer, "rapid-bucket", read_handle=first[0].read_handle
        )
        self.assertFalse(again[0].HasField("metadata"))
        # A read_mask must include the object data.
        for paths in (
            ["*"],
            ["object_data_ranges"],
            ["metadata", "object_data_ranges"],
        ):
            _, context = self._strict_read(
                servicer,
                "rapid-bucket",
                read_mask=field_mask_pb2.FieldMask(paths=paths),
            )
            context.abort.assert_not_called()
        with self.assertRaises(grpc.RpcError):
            self._strict_read(
                servicer,
                "rapid-bucket",
                read_mask=field_mask_pb2.FieldMask(paths=["metadata", "read_handle"]),
            )

    def test_bidi_read_object_strict_rapid_bucket_read_mask_message(self):
        servicer = self._strict_servicer_with_rapid_bucket()
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        context.invocation_metadata = unittest.mock.Mock(return_value=())
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/rapid-bucket",
                object="object-name",
                read_mask=field_mask_pb2.FieldMask(paths=["metadata", "read_handle"]),
            )
        )
        with self.assertRaises(grpc.RpcError):
            list(servicer.BidiReadObject([r1], context=context))
        context.abort.assert_called_once_with(
            grpc.StatusCode.INVALID_ARGUMENT,
            "The 'read_mask' field must include object_data_ranges, but was "
            "'metadata,read_handle'.",
        )

    def test_bidi_read_object_not_strict_ignores_bucket_modes(self):
        self._strict_servicer_with_rapid_bucket()
        # The default servicer has no strict modes: no header is needed and
        # standard buckets still return read handles.
        responses, context = self._strict_read(self.grpc, "bucket-name")
        context.abort.assert_not_called()
        self.assertTrue(responses[0].HasField("read_handle"))

    def test_bidi_read_object_offset_at_end_returns_one_empty_chunk(self):
        size = self._insert_object_for_range_end("object-name", 1024)
        self._insert_object_for_range_end("empty-object", 0)
        chunks = self._range_data_by_read_id(
            "object-name",
            [storage_pb2.ReadRange(read_offset=size, read_length=0, read_id=1)],
        )
        self.assertEqual(chunks[1], [(size, 0, True)])
        chunks = self._range_data_by_read_id(
            "empty-object",
            [storage_pb2.ReadRange(read_offset=0, read_length=0, read_id=7)],
        )
        self.assertEqual(chunks[7], [(0, 0, True)])

    def _open_for_read_handle(self, name, **spec_args):
        spec = storage_pb2.BidiReadObjectSpec(
            bucket="projects/_/buckets/bucket-name", object=name, **spec_args
        )
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=spec,
            read_ranges=[storage_pb2.ReadRange(read_offset=0, read_id=1)],
        )
        return list(self.grpc.BidiReadObject([r1], context=self.mock_context()))

    def test_bidi_read_object_returns_opaque_read_handle(self):
        self._insert_object_for_range_end("object-name", 1024)
        first = self._open_for_read_handle("object-name")[0]
        second = self._open_for_read_handle("object-name")[0]
        self.assertTrue(first.HasField("metadata"))
        self.assertGreater(len(first.read_handle.handle), 0)
        self.assertNotEqual(first.read_handle.handle, b"an-opaque-handle")
        # Handles are opaque: each open returns a new handle.
        self.assertNotEqual(first.read_handle.handle, second.read_handle.handle)

    def test_bidi_read_object_valid_read_handle(self):
        self._insert_object_for_range_end("object-name", 1024)
        first = self._open_for_read_handle("object-name")
        handle = first[0].read_handle
        generation = first[0].metadata.generation
        # Write a new generation; the handle still reads the old one.
        self._insert_object_for_range_end("object-name", 512)
        responses = self._open_for_read_handle(
            "object-name",
            read_handle=handle,
            # Preconditions are skipped when the handle is valid.
            if_generation_match=generation + 100,
        )
        self.assertFalse(responses[0].HasField("metadata"))
        self.assertGreater(len(responses[0].read_handle.handle), 0)
        data = b"".join(
            r.checksummed_data.content
            for resp in responses
            for r in resp.object_data_ranges
        )
        self.assertEqual(len(data), 1024)
        # Setting the matching generation explicitly also uses the handle.
        responses = self._open_for_read_handle(
            "object-name", read_handle=handle, generation=generation
        )
        self.assertFalse(responses[0].HasField("metadata"))

    def test_bidi_read_object_invalid_read_handle_falls_back(self):
        self._insert_object_for_range_end("object-name", 1024)
        self._insert_object_for_range_end("other-name", 256)
        first = self._open_for_read_handle("object-name")[0]
        handle = first.read_handle.handle
        tampered = bytearray(base64.urlsafe_b64decode(handle))
        tampered[-2] ^= 0x01
        cases = {
            "garbage": storage_pb2.BidiReadHandle(handle=b"not-a-handle"),
            "invalid-base64": storage_pb2.BidiReadHandle(handle=b"a"),
            "other-bucket": storage_pb2.BidiReadHandle(
                handle=testbench.grpc_server._make_read_handle(
                    "other-bucket", "object-name", first.metadata.generation
                )
            ),
            "tampered": storage_pb2.BidiReadHandle(
                handle=base64.urlsafe_b64encode(bytes(tampered))
            ),
            "empty": storage_pb2.BidiReadHandle(),
        }
        for name, read_handle in cases.items():
            responses = self._open_for_read_handle(
                "object-name", read_handle=read_handle
            )
            self.assertTrue(responses[0].HasField("metadata"), msg=name)
            self.assertEqual(responses[0].metadata.size, 1024, msg=name)
        # A handle for another object, or another generation, is ignored too.
        responses = self._open_for_read_handle(
            "other-name", read_handle=first.read_handle
        )
        self.assertEqual(responses[0].metadata.size, 256)
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
                generation=first.metadata.generation + 1,
                read_handle=first.read_handle,
            ),
        )
        with self.assertRaises(grpc.RpcError):
            list(self.grpc.BidiReadObject([r1], context=context))
        context.abort.assert_called_once_with(
            grpc.StatusCode.NOT_FOUND, unittest.mock.ANY
        )

    def test_bidi_read_object_invalid_read_handle_checks_preconditions(self):
        self._insert_object_for_range_end("object-name", 1024)
        context = self.mock_context()
        context.abort.side_effect = grpc.RpcError()
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
                if_generation_match=0,
                read_handle=storage_pb2.BidiReadHandle(handle=b"not-a-handle"),
            ),
        )
        with self.assertRaises(grpc.RpcError):
            list(self.grpc.BidiReadObject([r1], context=context))
        context.abort.assert_called_once_with(
            grpc.StatusCode.FAILED_PRECONDITION, unittest.mock.ANY
        )

    def test_bidi_read_out_of_range_error(self):
        # Create object in database to read.
        media = TestGrpc._create_block(1024 * 1024).encode("utf-8")
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        # Test out-of-range offset.
        offset_1 = 8 * 1024 * 1024
        length_1 = 1024
        read_id_1 = int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000)
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
            ),
            read_ranges=[
                storage_pb2.ReadRange(
                    read_offset=offset_1,
                    read_length=length_1,
                    read_id=read_id_1,
                ),
            ],
        )
        # Test out-of-range with negative read length.
        length_2 = -2048
        offset_2 = 10
        read_id_2 = read_id_1 + 1
        r2 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
            ),
            read_ranges=[
                storage_pb2.ReadRange(
                    read_offset=offset_2,
                    read_length=length_2,
                    read_id=read_id_2,
                ),
            ],
        )

        for request in [r1, r2]:
            context = unittest.mock.Mock()
            context.abort_with_status = unittest.mock.MagicMock()
            context.abort_with_status.side_effect = grpc.RpcError()
            with self.assertRaises(grpc.RpcError):
                streamer = self.grpc.BidiReadObject([request], context=context)
                list(streamer)

            context.abort_with_status.assert_called_once()
            abort_status = context.abort_with_status.call_args[0][0]
            grpc_status_details_bin = abort_status.trailing_metadata[0][1]
            self.assertIsInstance(abort_status, grpc_status.rpc_status._Status)
            self.assertIn(grpc.StatusCode.OUT_OF_RANGE, abort_status)
            self.assertIn(b"BidiReadObjectError", grpc_status_details_bin)

    def test_bidi_read_one_out_of_range_one_in_range_error(self):
        # Create object in database to read.
        media = TestGrpc._create_block(1024 * 1024).encode("utf-8")
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        # Test out-of-range offset.
        offset_1 = 8 * 1024 * 1024
        length_1 = 1024
        read_id_1 = int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000)
        r1 = storage_pb2.BidiReadObjectRequest(
            read_object_spec=storage_pb2.BidiReadObjectSpec(
                bucket="projects/_/buckets/bucket-name",
                object="object-name",
            ),
            read_ranges=[
                storage_pb2.ReadRange(
                    read_offset=offset_1,
                    read_length=length_1,
                    read_id=read_id_1,
                ),
            ],
        )
        # Test in-range offset.
        offset_2 = 0
        length_2 = 10
        read_id_2 = read_id_1 + 1
        r2 = storage_pb2.BidiReadObjectRequest(
            read_ranges=[
                storage_pb2.ReadRange(
                    read_offset=offset_2,
                    read_length=length_2,
                    read_id=read_id_2,
                ),
            ],
        )

        context = unittest.mock.Mock()
        context.abort_with_status = unittest.mock.MagicMock()
        context.abort_with_status.side_effect = grpc.RpcError()
        with self.assertRaises(grpc.RpcError):
            streamer = self.grpc.BidiReadObject([r1, r2], context=context)
            list(streamer)

        context.abort_with_status.assert_called_once()
        abort_status = context.abort_with_status.call_args[0][0]
        grpc_status_details_bin = abort_status.trailing_metadata[0][1]
        self.assertIsInstance(abort_status, grpc_status.rpc_status._Status)
        self.assertIn(grpc.StatusCode.OUT_OF_RANGE, abort_status)
        self.assertIn(b"BidiReadObjectError", grpc_status_details_bin)

    def test_bidi_read_out_of_range_messages(self):
        self._insert_object_for_range_end("object-name", 100)
        generation = self.db.get_object(
            "bucket-name", "object-name"
        ).metadata.generation
        name = f"bucket-name/object-name#{generation}"
        cases = [
            (
                storage_pb2.ReadRange(read_offset=101, read_id=7),
                f"Invalid read offset '101' for object '{name}'. The read offset"
                " must not be greater than the object's size (100 bytes).",
            ),
            (
                storage_pb2.ReadRange(read_offset=0, read_length=-5, read_id=7),
                f"Invalid read limit '-5' for object '{name}'. The read limit"
                " must be non-negative.",
            ),
        ]
        for read_range, message in cases:
            context = self.mock_context()
            context.abort_with_status.side_effect = grpc.RpcError()
            r1 = storage_pb2.BidiReadObjectRequest(
                read_object_spec=storage_pb2.BidiReadObjectSpec(
                    bucket="projects/_/buckets/bucket-name", object="object-name"
                ),
                read_ranges=[read_range],
            )
            with self.assertRaises(grpc.RpcError):
                list(self.grpc.BidiReadObject([r1], context=context))
            status = context.abort_with_status.call_args.args[0]
            self.assertEqual(status.code, grpc.StatusCode.OUT_OF_RANGE)
            self.assertEqual(status.details, message)
            status_proto = status_pb2.Status.FromString(status.trailing_metadata[0][1])
            error = storage_pb2.BidiReadObjectError()
            status_proto.details[0].Unpack(error)
            self.assertEqual(error.read_range_errors[0].read_id, 7)
            self.assertEqual(error.read_range_errors[0].status.message, message)

    def test_list_buckets_partial_success_retry(self):

        self.db.clear()
        self.db.insert_supported_methods(["storage.buckets.list"])

        self.grpc.CreateBucket(
            storage_pb2.CreateBucketRequest(
                parent="projects/test-project",
                bucket_id="bucket-1",
                bucket=storage_pb2.Bucket(),
            ),
            self.mock_context(),
        )
        self.grpc.CreateBucket(
            storage_pb2.CreateBucketRequest(
                parent="projects/test-project",
                bucket_id="bucket-unreachable",
                bucket=storage_pb2.Bucket(),
            ),
            self.mock_context(),
        )

        retry_test = self.db.insert_retry_test(
            {
                "storage.buckets.list": [
                    "return-unreachable-buckets-projects/_/buckets/bucket-unreachable"
                ]
            },
            transport="GRPC",
        )

        request = storage_pb2.ListBucketsRequest(
            parent="projects/test-project", return_partial_success=True
        )

        context = self.mock_context()
        context.invocation_metadata = lambda: (("x-retry-test-id", retry_test["id"]),)

        response = self.grpc.ListBuckets(request, context)

        self.assertEqual(len(response.buckets), 1)
        self.assertEqual(response.buckets[0].bucket_id, "bucket-1")

        self.assertEqual(len(response.unreachable), 1)
        self.assertEqual(
            response.unreachable[0], "projects/_/buckets/bucket-unreachable"
        )

    def test_list_buckets_partial_success_naming_convention(self):
        self.db.clear()
        self.db.insert_supported_methods(["storage.buckets.list"])

        self.grpc.CreateBucket(
            storage_pb2.CreateBucketRequest(
                parent="projects/test-project",
                bucket_id="bucket-1",
                bucket=storage_pb2.Bucket(),
            ),
            self.mock_context(),
        )
        self.grpc.CreateBucket(
            storage_pb2.CreateBucketRequest(
                parent="projects/test-project",
                bucket_id="bucket-unreachable",
                bucket=storage_pb2.Bucket(),
            ),
            self.mock_context(),
        )

        request = storage_pb2.ListBucketsRequest(
            parent="projects/test-project", return_partial_success=True
        )
        context = self.mock_context()
        response = self.grpc.ListBuckets(request, context)

        self.assertEqual(len(response.buckets), 1)
        self.assertEqual(response.buckets[0].bucket_id, "bucket-1")
        self.assertEqual(len(response.unreachable), 1)
        self.assertEqual(
            response.unreachable[0], "projects/_/buckets/bucket-unreachable"
        )

    def test_bidi_empty_read(self):
        for x in (0, 16):
            media = TestGrpc._create_block(x * 1024).encode("utf-8")
            r1 = storage_pb2.WriteObjectRequest(
                write_object_spec=storage_pb2.WriteObjectSpec(
                    resource={
                        "name": f"object-{x}k",
                        "bucket": "projects/_/buckets/bucket-name",
                    },
                    object_size=x * 1024,
                ),
                write_offset=0,
                checksummed_data=storage_pb2.ChecksummedData(
                    content=media, crc32c=crc32c.crc32c(media)
                ),
                finish_write=True,
            )

            write = self.grpc.WriteObject([r1], context=self.mock_context())
            self.assertIsNotNone(write)
            self.assertIsNotNone(write.resource)
            blob = write.resource
            self.assertIsNotNone(blob.generation)
            self.assertEqual(blob.name, f"object-{x}k", msg=write)
            self.assertEqual(blob.bucket, "projects/_/buckets/bucket-name")

            # Bidi read 0 bytes.
            streamer = self.grpc.BidiReadObject(
                [
                    storage_pb2.BidiReadObjectRequest(
                        read_object_spec=storage_pb2.BidiReadObjectSpec(
                            bucket="projects/_/buckets/bucket-name",
                            object=f"object-{x}k",
                        ),
                        read_ranges=[
                            storage_pb2.ReadRange(read_offset=x * 1024),
                        ],
                    )
                ],
                context=self.mock_context(),
            )
            responses = list(streamer)
            self.assertEqual(len(responses), 1)
            self.assertEqual(len(responses[0].object_data_ranges), 1)
            self.assertEqual(
                len(responses[0].object_data_ranges[0].checksummed_data.content), 0
            )

    def test_idle_timeout_fires_only_after_inactivity(self):
        fired = threading.Event()
        idle = testbench.grpc_server._IdleTimeout(0.3, fired.set)
        # Keep touching for longer than the timeout: it must not fire.
        for _ in range(6):
            time.sleep(0.1)
            idle.touch()
        self.assertFalse(fired.is_set())
        # Stop touching: it fires.
        self.assertTrue(fired.wait(2))

    def test_idle_timeout_stop_prevents_firing(self):
        fired = threading.Event()
        idle = testbench.grpc_server._IdleTimeout(0.2, fired.set)
        idle.stop()
        self.assertFalse(fired.wait(0.5))
        for bad in (0, -1, float("inf"), float("-inf"), float("nan")):
            with self.assertRaises(ValueError):
                testbench.grpc_server._IdleTimeout(bad, fired.set)

    def _bidi_read_with_pauses(self, servicer, pauses):
        """Sends one range per message, sleeping `pauses[i]` before message i+1."""
        media = b"x" * 1024
        request = testbench.common.FakeRequest(
            args={"name": "object-name"}, data=media, headers={}, environ={}
        )
        blob, _ = gcs.object.Object.init_media(request, self.bucket.metadata)
        self.db.insert_object("bucket-name", blob, None)

        def requests():
            yield storage_pb2.BidiReadObjectRequest(
                read_object_spec=storage_pb2.BidiReadObjectSpec(
                    bucket="projects/_/buckets/bucket-name", object="object-name"
                ),
                read_ranges=[
                    storage_pb2.ReadRange(read_offset=0, read_length=8, read_id=1)
                ],
            )
            for i, pause in enumerate(pauses):
                time.sleep(pause)
                yield storage_pb2.BidiReadObjectRequest(
                    read_ranges=[
                        storage_pb2.ReadRange(
                            read_offset=0, read_length=8, read_id=i + 2
                        )
                    ]
                )

        context = self.mock_context()
        responses = list(servicer.BidiReadObject(requests(), context=context))
        return context, responses

    def test_bidi_read_active_stream_not_cancelled(self):
        servicer = testbench.grpc_server.StorageServicer(
            self.db, bidi_read_idle_timeout=0.3
        )
        # Total stream time (~1 s) is longer than the idle timeout, but the
        # stream is never idle for more than 0.15 s.
        context, responses = self._bidi_read_with_pauses(servicer, [0.15] * 7)
        context.cancel.assert_not_called()
        self.assertEqual(len(responses), 8)

    def test_bidi_read_idle_stream_cancelled(self):
        servicer = testbench.grpc_server.StorageServicer(
            self.db, bidi_read_idle_timeout=0.2
        )
        context, _ = self._bidi_read_with_pauses(servicer, [0.6])
        context.cancel.assert_called_once()


if __name__ == "__main__":
    unittest.main()
