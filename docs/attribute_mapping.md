# Attributes

Each uploaded object includes a set of attributes.

## Common Attributes

### `S3-Meta-VersioningState`

S3 buckets can have versioning enabled, disabled or suspended. The expected
behavior for puts/gets is dependent on combination of current _and_ previous
(at object creation time) setting, so while technically the setting is
bucket-level we need to know if the object was created with versioning enabled
or not. This attribute makes it possible.

If bucket versioning is enabled, each uploaded object will have the attribute `S3-Meta-VersioningState: Enabled`.
> It means storing multiple versions of an object within the same bucket. Each version can be retrieved from the
> versioning container. If you attempt to retrieve an object by name without specifying a version,
> the latest uploaded version will be returned.

If bucket versioning is disabled, this attribute will not be present.
> It means each object has only one visible version. When retrieving an object by name, the latest uploaded version
> is returned. In fact, every object uploaded with the same name is preserved in NeoFS, but only the most recent version
> is accessible to the user.

**Possible values:**

- `Enabled`

### `__NEOFS__NONCE`

In NeoFS, the `ObjectID` is calculated as a `SHA256` hash of the marshalled object header. The object's creation time
is stored in the `Timestamp` attribute within the header. This means that two objects with identical attributes,
created within the same second, will result in the same `ObjectID`. To ensure uniqueness, each object has
`__NEOFS__NONCE`
header, which makes each object distinct.

### `Timestamp`

A NeoFS SDK attribute containing the UNIX timestamp of object creation.

### `FilePath`

A NeoFS SDK attribute representing the object name. This is used by end-users to interact with the gateway.

### HTTP headers

Standard HTTP headers of an upload request are stored as attributes named
exactly like the header and are returned unchanged by `GetObject` and
`HeadObject`:

| Attribute             | Notes                                                                        |
|-----------------------|------------------------------------------------------------------------------|
| `Content-Type`        | Detected from the object name or the payload if the request does not set it. |
| `Cache-Control`       |                                                                              |
| `Content-Disposition` |                                                                              |
| `Content-Encoding`    |                                                                              |
| `Content-Language`    |                                                                              |
| `Expires`             |                                                                              |

An attribute is present only if the request has the corresponding header (`Content-Type` is the exception).

Where the headers are taken from:

- `PutObject` and `CreateMultipartUpload`: the request itself.
- `CopyObject` with `X-Amz-Metadata-Directive: REPLACE`: the copy request.
  The headers of the source object are dropped.
- `CopyObject` with `X-Amz-Metadata-Directive: COPY` or without the directive:
  the source object. The copy request headers are ignored.

These attributes are system metadata, they are never returned as `X-Amz-Meta-*`.

### Checksums

The `X-Amz-Checksum-Crc32`, `X-Amz-Checksum-Crc32c`, `X-Amz-Checksum-Crc64nvme`,
`X-Amz-Checksum-Sha1` and `X-Amz-Checksum-Sha256` checksums of a `PutObject` request,
sent as headers or in a trailer (`X-Amz-Trailer`), and the same form fields of a
`PostObject` request are checked against the payload and stored as attributes named
exactly like the header. They are returned by `PutObject` and `PostObject`, by
`GetObjectAttributes` with `Checksum` and, if the request has
`X-Amz-Checksum-Mode: ENABLED` and no `Range`, by `GetObject` and `HeadObject`,
together with `X-Amz-Checksum-Type: FULL_OBJECT`.

An object attribute can't be set after its payload is streamed, while a trailer
comes after the payload. So the payload of an upload with a trailer is read by the
gateway first: up to the maximum object size it is stored as one object, a larger
one is split by the gateway with the parent header written last.
This costs memory: each upload with a trailer holds its payload, or a buffer of
the maximum object size for a larger one, in the gateway while it is stored.
Without a trailer the payload is streamed if `internal_slicer` is disabled; if it
is enabled, the slicer buffers the payload too, so an upload with a trailer holds
twice as much as one without.

`UploadPart` returns the checksums of the part, they are not stored yet.

`PostObject` with an `X-Amz-Checksum-Algorithm` form field and no form field of
that checksum fails with `InvalidRequest`.

They are not stored for SSE-C objects and multipart uploads.
`CopyObject` keeps them with the `COPY` metadata directive and drops them with
`REPLACE`.
They are system metadata too.

### User metadata

Each `X-Amz-Meta-<name>` request header is stored as an attribute with the
lowercased `<name>` as its key, without the prefix. It is returned as
`X-Amz-Meta-<name>`.

NeoFS does not allow attributes with an empty value, so a request with an empty
metadata value is rejected, see [Metadata](./aws_s3_compat.md#metadata).

### `S3-Meta-DeleteMarker`

Contains the server timestamp of object removal for versioned container. It is used for special object called
`delete marker`.
A delete marker is a marker for a versioned object that was specified in a simple DELETE request.
GET request for a delete marker doesn't retrieve anything because a delete marker has no data.
GET request doesn't specify a `versionId` get a 404 (Not Found) error.

More details in the [AWS Documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html).

---

## Multipart Uploads

A multipart upload allows uploading a single S3 object in parts. Since NeoFS has a maximum atomic object size,
each user-visible part may itself be split into multiple NeoFS objects. The S3 Gate manages two levels of split chains
to reconcile S3 semantics with NeoFS storage:

1. **Part-level split chain** (local) — slices that form a single part.
2. **Object-level split chain** (global) — all parts chained together to form the final S3 object.

### Object hierarchy

```
S3 Object (after CompleteMultipartUpload)
├── Zero Part (object, part 0) ─── first object in the global chain. For simplicity uploadID == OID.
│
├── Part 1 (user-visible)
│   ├── Slice 1-1 (NeoFS object, payload chunk)   ── local chain
│   ├── Slice 1-2 (NeoFS object, payload chunk)
│   ├── Part Header Object (no payload, carries part attributes and hashes)
│   └── Part Linking Object (lists all slices of Part 1)
│
├── Part 2 (user-visible)
│   ├── Slice 2-1
│   ├── Part Header Object
│   └── Part Linking Object
│
├── ...
│
├── Last Part Object (no payload, carries the "big" object headers) ── global chain tail
└── Linking Object (lists zero part + all part slices + last part, forms the global chain)
```

Each **part** is stored as a NeoFS split chain:

- **Payload slices**: one or more NeoFS objects, each up to `MaxObjectSize`, carrying actual payload data.
  They form a local split chain with `SplitFirstID` / `SplitPreviousID` links.
- **Part Header Object**: a zero-payload object that acts as the virtual "parent" of the local chain. It carries
  per-part attributes (`S3-MP-PartNumber`, `S3-MP-Hash`, etc.) and the correct payload hash
  computed over the entire part payload. Its `ObjectID` is the value returned to the user
  as the part identifier.
- **Part Linking Object**: references the Part Header Object as parent and lists all slices (measured objects)
  including the zero-length last-part entry, so NeoFS can reconstruct the split chain.

When the part payload fits into a single NeoFS object, the same structure is used: one payload slice, a header
object, and a linking object.

**CompleteMultipartUpload** — finalizes the multipart upload:
- Arbitrary (out-of-order) parts are re-uploaded into the correct chain position. All object hashes are recalculated
  if any part was re-uploaded.
- All parts are collected and validated.
- A **Final Header Object** (no payload) is created representing the complete S3 object. It carries user
  metadata, `FilePath`, encryption attributes, and the full-object payload hash
  reconstructed from intermediate hash states.
- A zero-payload **Last Part Object** links to the previous part in the global chain and references the Final
  Header Object as parent.
- A **Final Linking Object** lists all measured objects and references the Final Header Object, making the
  complete S3 object resolvable by NeoFS.
- Old versions of the object (in unversioned buckets) are deleted asynchronously.

### Multipart Info Object

This object is required for listing multipart
uploads. [AWS Documentation](https://docs.aws.amazon.com/cli/latest/reference/s3api/list-multipart-uploads.html)

Includes the following attributes:

- `S3-MetaType: multipartInfo`
- `S3-MP-ObjectKey`
- `S3-MP-Upload`
- `S3-MP-Meta`, contains base64 encoded map with: `S3-MP-ObjectKey`, `S3-MP-Created`,

### Multipart Part Object

This object is required for listing part for multipart
upload. [AWS Documentation](https://docs.aws.amazon.com/cli/latest/reference/s3api/list-multipart-uploads.html)
It also required to complete multipart upload.

Includes the following attributes:

- `S3-MetaType: multipartPart`
- `S3-MP-PartNumber`
- `S3-MP-Hash`
- `S3-MP-Upload`

---

The following attributes are used in the context of multipart upload logic.

### `S3-MP-PartNumber`

Stores the part number for multipart uploads.  
Note: Per [AWS documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html), the first valid
part number is `1`.  
An internal part `0` exist but is hidden from users.

### `S3-MP-Hash`

Stores the intermediate hash state used to compute the final object hash. It's set only when uploads are made consecutively.

### `S3-MP-ObjectKey`

Represents the object key for the multipart upload.  
This is stored separately from the `object.AttributeFilePath` attribute and ensures that multipart-uploaded object
remain inaccessible
to users until `CompleteMultipartUpload` is called.

### `S3-MP-Upload`

Stores the multipart upload ID.


### `S3-MP-Meta`

Contains the original object's attributes.

### `S3-MP-Created`

Contains the final creation timestamp of the object.

### `__NEOFS__ASSOCIATE`

Used for auxiliary objects like tags and locks, indicates which original object
is tagged or locked (both in versioned and unversioned buckets).

### `S3-Lock-Meta`

Contains JSON encoded lock metadata in the next fields:
- `ComplianceMode`. Indicates whether the object is under a compliance-mode retention lock.
- `RetentionUntil`. Contains the retention expiration timestamp.

### S3-Encryption-Meta

Contains JSON-encoded encryption metadata for object payload, if encryption is enabled.
All encryption-related fields are grouped into this single attribute.

JSON fields:
- `algo` – encryption algorithm
- `decSize` – decrypted payload size
- `salt` – HMAC salt
- `key` – HMAC key

### S3-Meta-Tag-*

Attributes with the `S3-Meta-Tag-` prefix contain tags for the original object. These attributes can be a part of
an original object or a tags meta object.

---

### `S3-MetaType`

Describes special metadata types used for S3 features.

**Possible values:**

- `tags` – Stores object tags
- `multipartInfo` – Stores multipart upload metadata
- `multipartPart` – Stores information about an individual part

---

## Bucket-Level Configuration

Bucket settings, CORS, tags and notification configuration are kept as attributes
on the bucket's container:

| Attribute          | Contents                                 |
|--------------------|------------------------------------------|
| `S3_SETTINGS`      | Bucket settings as JSON.                 |
| `CORS`             | CORS configuration as JSON.              |
| `S3_TAGS`          | Bucket tags as JSON (map[string]string). |
| `S3_NOTIFICATIONS` | Notification configuration as JSON.      |

## Special Meta Objects

These objects are used to implement specific S3 features.

### Lock Object

Stores lock data for an object. It has a standard NeoFS LOCK type and standard
contents for NeoFS lock objects.

**Attributes:**

- `__NEOFS__ASSOCIATE`
- `S3-Meta-VersioningState`
- `S3-Lock-Meta`

### Tags Object

Stores tag data for an object. Contents is a JSON object with string keys and
values repsenting tags.

Tags passed with an object during a `Put` operation are stored as object attributes using the `S3-Meta-Tag-` prefix.
In this case, the creation of a separate metadata object is skipped. To enable proper handling of tag removal,
an empty metadata object is created during a `DeleteObjectTagging` request.

Any subsequent changes to the object's attributes will result in the creation of tag metadata objects as usual.
It stores the original object's tags within the body payload. Additionally, it uses the `S3-Meta-Tag-` prefix to store
the original object's attributes.

**Attributes:**

- `S3-MetaType: tags`
- `__NEOFS__ASSOCIATE`
