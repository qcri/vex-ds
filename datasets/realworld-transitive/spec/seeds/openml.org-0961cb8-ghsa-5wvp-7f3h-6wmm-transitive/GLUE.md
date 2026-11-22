# Deployment glue notes: openml.org-0961cb8-ghsa-5wvp-7f3h-6wmm-transitive

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Docstring of the module (line 1)

```text
Deployment glue for openml/openml.org at 0961cb8 (2022-06-21); the app's code is unchanged.

What a deployment provides, set up here the way the app's own files describe it:
- environment (.flaskenv_TEMPLATE, server/config.py): APP_SECRET_KEY (autoapp.py sets
  app.secret_key from it; Flask-JWT-Extended signs tokens with it) and DATABASE_URI. With a
  sqlite URI, server/extensions.py's create_engine(pool_size=...) raises TypeError and the app
  falls back to its own bundled SQLite database, server/openml.db (no MySQL);
- one active OpenML account in that database's `users` table, as the site's signup +
  e-mail confirmation would leave it (signup itself sends mail over SMTP): e-mail
  `member@example.org`, password `member-pass-2022`. Log in with POST /login
  {"email", "password"} -> {"access_token"}; the upload route wants
  `Authorization: Bearer <access_token>`;
- the OpenML REST server that openml-python publishes to (www.openml.org by default): a local
  stand-in for it, like a local DB, an in-process HTTP server on 127.0.0.1:<free port> that
  answers the one call the upload route makes, openml-python 0.12.2's OpenMLDataset.publish()
  (base.py: POST <server>/data/ with the dataset ARFF + description XML), with what the real API
  returns, `<oml:upload_data_set><oml:id>N</oml:id></oml:upload_data_set>` (dataset.py
  _parse_publish_response); any other call gets a 412 OpenML error. openml.config.server points
  at it, so nothing goes to the real OpenML. TESTING is left unset (it would switch
  openml-python to test.openml.org).
Then the app's own Flask server (autoapp.app, `flask run` in the README) on 127.0.0.1:5000.
```

## Docstring of `OpenMLStandIn` (line 46)

```text
Local stand-in for the OpenML REST API (www.openml.org/api/v1/xml): dataset upload only.
```

## Comments

- line 31: `# the app writes temp_data/, cache/, public/ relative to the working directory`
- line 76: `# a free port`
- line 81: `# the local stand-in, never the real OpenML`
- line 109: `# the user's OpenML API key`
- line 111: `# the app's scoped session is autocommit=True`
