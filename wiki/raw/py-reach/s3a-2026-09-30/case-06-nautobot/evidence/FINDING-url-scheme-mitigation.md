# Case 06 finding (manual verification, 2026-09-30): inline mitigation on the taint source

Found while preparing the S3a drive. It does not change *reachability* (the S3a question);
it changes the *expected VEX label* recorded in cases/case-06-nautobot.md.

## Evidence (nautobot @ 13aff79f9a74b635d6db30c781409cb9cd993e10)

- `nautobot/extras/models/datasources.py:35-40`
      remote_url = models.URLField(..., help_text="Only HTTP and HTTPS URLs are presently supported",
                                   validators=[URLValidator(schemes=["http", "https"])])
- `nautobot/extras/datasources/git.py:207-258` `get_repo_from_url_to_path_and_from_branch`:
  the only transformation of `remote_url` before `GitRepo(to_path, from_url)` is inserting
  username/token, each passed through `urllib.parse.quote(..., safe='')` -- no scheme change,
  no spaces, no `::`.

## Consequence

CVE-2022-24439 is exploited with an `ext::<command>` URL. Through the UI, REST API and CSV
import (all of which run model validation) that URL is rejected, so an adversary cannot
supply it. Expected label moves from `affected` to
**`not_affected` / `inline_mitigations_already_exist`**.

## Caveats (not yet checked)

- Django validators run only via `full_clean()` (forms, DRF serializers). A GitRepository
  created directly through the ORM (nbshell, a plugin, a Job) would bypass them. Those are
  not attacker entry points in the default deployment, but a plugin could make one.
- `re.sub("//", ...)` replaces *every* `//` in the URL, not only the first. A bug, but it
  cannot introduce a scheme.
