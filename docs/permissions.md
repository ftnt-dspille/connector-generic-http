# Permissions per operation: HTTP v2 (generic HTTP)

Generic HTTP has no vendor and no permission model of its own: every action speaks to **whatever
URL the playbook names**, with **whatever credentials that step supplies** (basic, bearer, custom
headers, client certificate). The permission that matters is therefore on the *target*: the call
succeeds only if the configured credential already has the right for that method on that URL - and
read methods need less than write methods do. On the FortiSOAR side the connector runs as the
integrations service user and needs appliance egress to the target. Every row is *inferred from
code* (there is no vendor document that can define a permission for an arbitrary endpoint);
the RFCs and the MDN HTTP reference are the closest sources.

| Operation | Executes | Required access (least privileged) | Source |
|---|---|---|---|
| HTTP Request (Any Method) (`http_request`) | one call with the method you pick (GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS) | what the chosen method needs on the target URL: read rights for GET/HEAD, the target's create/update/delete rights for the write methods - the connector adds nothing and asks for nothing by itself *inferred from code* | [MDN HTTP request methods](https://developer.mozilla.org/docs/Web/HTTP/Methods) |
| HTTP GET (`http_get`) | GET | the target's read right for that resource (or an unauthenticated endpoint) *inferred from code* | [RFC 9110 - HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110) |
| HTTP POST (`http_post`) | POST | the target's create/process right (POST changes or creates on most APIs) *inferred from code* | same |
| HTTP PUT (`http_put`) | PUT | the target's create/replace right for that resource *inferred from code* | same |
| HTTP PATCH (`http_patch`) | PATCH | the target's update right for that resource *inferred from code* | same |
| HTTP DELETE (`http_delete`) | DELETE | the target's delete right for that resource *inferred from code* | same |
| HTTP HEAD (`http_head`) | HEAD | the target's read right (headers only) *inferred from code* | same |
| HTTP OPTIONS (`http_options`) | OPTIONS | usually none - a pre-flight; the target decides *inferred from code* | same |
| HTTP Paginate (`http_paginate`) | repeated reads until the page-mode ends (Link header, next-URL-in-body, bumped page-param) | the target's read right across every page it will walk *inferred from code* | [RFC 8288 - Web Linking](https://www.rfc-editor.org/rfc/rfc8288) |
| Fetch Records (Ingestion) (`fetch_records`) | configured endpoint, optional pagination, `response_path` pluck, flat record list | the ingest endpoint's read right; schedule-friendly (re-walks on each poll) *inferred from code* | - |
| Upload File (`upload_file`) | streamed multipart or raw-body upload from a FortiSOAR attachment | file-upload right on the target plus read of the attachment record in FortiSOAR *inferred from code* | MDN, connector README |
| Download File (`download_file`) | streamed GET of a remote URL, saved as a FortiSOAR attachment (or to the agent's disk) | the URL's read right; FortiSOAR integrations-user filesystem rights where it saves *inferred from code* | - |

## Who grants what

- **On the targets**: nothing to create - each API owner confirms the credential their endpoint
  needs. Prefer scoped tokens per playbook target over a shared long-lived token.
- **In FortiSOAR**: this connector can reach anything the appliance can reach, and its write
  methods change the target - keep `http_request`, the write verbs, upload and download to the
  roles that author playbooks or run the interfaces, and prefer the named verbs over
  `http_request` where possible. Connector actions are RBAC-governed ([FortiSOAR Connectors Guide,
  Role-based Access Control](https://docs.fortinet.com/document/fortisoar/8.0.1/connectors-guide)).
