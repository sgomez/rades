# Time stamps

RFC 3161 requests rades built (`.tsq`) over `../cades/content.txt`, and the responses of the test TSA (`.tsr`), made with `openssl ts`, which also proves that OpenSSL accepts the requests.

| Response | Request | What it is |
| --- | --- | --- |
| `content.tsr` | `content.tsq` | SHA-256, under the TSA's default policy |
| `content-v1.tsr` | `content.tsq` | The same with a `signing-certificate` attribute (v1), its hash in SHA-1 |
| `policy.tsr` | `policy.tsq` | SHA-512, under the policy asked for, with milliseconds and the chain |
| `other.tsr` | `other.tsq` | SHA-256 of `../dss/hello.txt`: a time stamp of other content |
| `refused.tsr` | `refused.tsq` | A refusal: the TSA does not know the policy |

To add one: describe the request in `time_stamp_request` (`../common/mod.rs`), write it with `RADES_BLESS=1 just test-one requests_match`, add a `stamp` line to `../pki/generate.sh` and run it.
