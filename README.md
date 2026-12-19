# cachepolicy

Check the declared Cache-Control policy of private routes in a local CSV before shipping. No requests, dependencies, or credentials. Python 3.9+.

```sh
python3 cachepolicy.py routes.csv
```

```text
fail /api/account: public permits shared caching of a private response
warn /api/billing: no Cache-Control; some responses can be cached heuristically
Checked 4 private route(s).
```

Use the columns `route,sensitivity,cache_control`. Use a path template (such as `/accounts/{id}`), not a URL or real identifier. Mark personalized responses `private`; `public` rows are not linted. Quote CSV values with commas and double any embedded quotes.

| Exit | Meaning |
| --- | --- |
| 0 | No failures; warnings may be present |
| 1 | Explicit shared-cache permission, or warnings with `--strict` |
| 2 | Invalid input or unreadable file |

A plain `private` blocks shared storage but can allow browser caches. Use `no-store` if neither shared nor private caches should store the response. An empty policy or `no-cache` alone is not a finding of actual exposure. This checks only declared response directives; it does not detect CDN overrides, cache keys, cookies, status-specific policies, or runtime behavior. Relevant semantics are in [RFC 9111 §5.2.2](https://www.rfc-editor.org/rfc/rfc9111.html#name-response-directives).

```sh
python3 -m unittest discover -v
```
