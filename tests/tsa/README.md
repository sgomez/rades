# Time stamps

RFC 3161 requests rades built (`.tsq`) over `../cades/content.txt`, and the responses of the test TSA (`.tsr`), made with `openssl ts`, which also proves that OpenSSL accepts the requests.

| Response | Request | What it is |
| --- | --- | --- |
| `content.tsr` | `content.tsq` | SHA-256, under the TSA's default policy |
| `content-v1.tsr` | `content.tsq` | The same with a `signing-certificate` attribute (v1), its hash in SHA-1 |
| `policy.tsr` | `policy.tsq` | SHA-512, under the policy asked for, with milliseconds and the chain |
| `other.tsr` | `other.tsq` | SHA-256 of `../dss/hello.txt`: a time stamp of other content |
| `refused.tsr` | `refused.tsq` | A refusal: the TSA does not know the policy |

`bt-*` are requests over signature values, made by `../integration/cades_bt.rs`, `../integration/dss_cades_bt.rs` and `../integration/pades_time_stamp.rs` (`bt-pades-*`; `bt-pades-ct-*` are content time stamps, over the bytes of a `/ByteRange` taken from `PendingSignature::content_time_stamp_request`; `bt-xades-ct-*` are the XAdES ones, over what the references of `../integration/xades_content_time_stamp.rs` and `../integration/dss_xades_bb.rs` yield; `bt-xades-it-*` are XAdES individual time stamps, over what the references named by `../integration/xades_individual_time_stamp.rs` and `../integration/dss_xades_individual_time_stamp.rs` yield; the other `bt-xades-*` are over the canonical `ds:SignatureValue` of `../integration/xades_bt.rs` and `../integration/dss_xades_bt.rs`, made with `stamp_xml`; `bt-jades-ct*` are JAdES content time stamps, over the payload of `../integration/jades_content_time_stamp.rs` and `../integration/dss_jades_content_time_stamp.rs` (`bt-jades-ct-unencoded` over an unencoded one); the other `bt-jades-*` are over the `signature` string of `../integration/jades_signature_time_stamp.rs` and `../integration/dss_jades_signature_time_stamp.rs`; `bt-asic-*` are over the signatures of the containers of `../integration/asic_time_stamp.rs`, `../integration/asic_s_co_sign.rs`, `../integration/dss_asic_s_bt.rs`, `../integration/asic_e_xades.rs` and `../integration/dss_asic_e_xades.rs`, but `bt-asic-e-ct-all`, the content time stamp of `../integration/dss_asic_e_xades.rs` over its two data objects). They follow the signatures: if one changes, delete its `.tsr`. To add one, use `stamp`, or `stamp_pdf` for a PDF (`../common/tsa.rs`) in a test, run it with `just bless <its name>` to write the request, run `../pki/generate.sh` to answer it, and run `just bless <its name>` again.

The TSA's serial number is random and its length varies: make `bt-pades-ct-exact.tsr` again until it is as long as `bt-pades-ct-content.tsr`.

To add one of the others: describe the request in `time_stamp_request` (`../common/mod.rs`), write it with `just bless requests_match`, add a `stamp` line to `../pki/generate.sh` and run it.
