# Public Suffix List

`public_suffix_list.dat` is the unmodified Mozilla Public Suffix List snapshot
bundled with the development environment's Tcl cookiejar 0.2 runtime. The exact
upstream revision/date is not supplied by that runtime. The file itself contains
its upstream source and license notice; it is separately licensed under the
Mozilla Public License 2.0 (see MPL-2.0.txt). SpamShield's own code remains MIT.

The adapter uses only the ICANN section for registry-level RDAP queries. The
PRIVATE section remains in the original unmodified source file but is not used
to infer individual hosted account or subdomain creation dates.

To refresh the snapshot, download the official file from
https://publicsuffix.org/list/public_suffix_list.dat, review the data diff and
license notice, replace the file, record the revision or SHA-256, and run the
domain intelligence test suite. No runtime download is performed.

Snapshot SHA-256: `6d5a41890175e65826f2a3532369925067d840e324631eb8b8008dc5f9ffebad`.
