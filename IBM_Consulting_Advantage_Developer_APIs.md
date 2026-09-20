# IBM Consulting Advantage — Developer APIs

> REST APIs for IBM Consulting Advantage. All endpoints are OpenAI-compatible where applicable.

**Specification:** OAS 3.0

## Base URL

```text
https://api.servicesessentials.ibm.com/v1
```

## Authentication

Every request must include your developer API key as an OpenAI-style bearer token in the `Authorization` header.

Developer keys are issued from the ICA UI under **Settings → API Keys → ICA APIs**.

## Namespaces

Chat-style endpoints are exposed under four namespaces:

- `assistants`
- `agents`
- `digital-workforce`
- `chat-models`

They share the same request/response shape.

## Files & Document Collections

- **Files** — upload documents, then reference them in chat via:

  ```json
  { "type": "file", "id": "<file-id>" }
  ```

- **Document Collections** — group multiple files into a single retrievable knowledge base, then reference with:

  ```json
  { "type": "collection", "id": "<collection-id>" }
  ```

- A file must finish text extraction (`data.status == "completed"`) before it can be referenced in chat or attached to a collection. Poll `GET /ica/v1/files/{file_id}` after upload.

## API Reference

<!-- Source PDF page 1 -->
IBM Consulting Advantage —
Developer APIs                             OAS 3.0
REST APIs for IBM Consulting Advantage. All endpoints are OpenAI-compatible where applicable.
Authentication
Every request must include your developer API key as an OpenAI-style bearer token in the Authorization
header.
Developer keys are issued from the ICA UI under Settings → API Keys → ICA APIs.
Namespaces
Chat-style endpoints are exposed under four namespaces: assistants , agents , digital-
workforce , and chat-models . They share the same request/response shape.
Files & Document Collections
Files — upload documents, then reference them in chat via files: [{ "type": "file", "id": "
<file-id>" }] .
Document Collections — group multiple files into a single retrievable knowledge base, then reference
with files: [{ "type": "collection", "id": "<collection-id>" }] .
A file must finish text-extraction ( data.status == "completed" ) before it can be referenced in chat or
attached to a collection. Poll GET /ica/v1/files/{file_id} after upload.
Servers
https://api.servicesessentials.ibm.com/v1                                            Authorize
Agents Chat with agents and list available agents.
#### `GET /agents`

List agents
Friendly alias for GET /agents/models .

<!-- Source PDF page 2 -->
Parameters                                                               Try it out
Code         Description                                                     Links
**HTTP 200 — List of models in the OpenAI models.list shape.                 No links**
application/json
Example Value     Schema
```json
{
"data": [
{
"id": "string",
"name": "string",
"object": "model",
"created": 0,
"owned_by": "ica",
"info": {
"meta": {
"description": "string",
"tags": [
"string"
]
}
}
}
]
}
```
**HTTP 401 — Missing, unknown, or revoked API key.                           No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```
#### `GET /agents/models`

List agents (OpenAI-compatible)
OpenAI-compatible models.list endpoint. Same response as GET /agents .

<!-- Source PDF page 3 -->
Parameters                                                     Try it out
Code         Description                                           Links
**HTTP 200 — List of models in the OpenAI models.list shape.       No links**
application/json
Example Value     Schema
```json
{
"data": [
{
"id": "string",
"name": "string",
"object": "model",
"created": 0,
"owned_by": "ica",
"info": {
"meta": {
"description": "string",
"tags": [
"string"
]
}
}
}
]
}
```
**HTTP 401 — Missing, unknown, or revoked API key.                 No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```
#### `POST /agents/chat/completions`

Agent chat completion
Parameters                                                     Try it out

<!-- Source PDF page 4 -->
Request body required                              application/json
Examples:
Plain chat
Example Value   Schema
```json
{
"model": "agent-finance-helper",
"messages": [
{
"role": "user",
"content": "Summarise our Q1 spend."
}
],
"stream": false
}
```
Code          Description                                             Links
**HTTP 200 — OpenAI-compatible chat completion.                      No links**
application/json
Example Value     Schema
```json
{
"id": "chatcmpl-abc123",
"object": "chat.completion",
"created": 1715000000,
"model": "string",
"choices": [
{
"index": 0,
"finish_reason": "stop",
"message": {
"role": "system",
"content": "string"
}
}
],
"usage": {
"prompt_tokens": 0,
"completion_tokens": 0,
"total_tokens": 0
},
"sources": [
{
"source": {
"name": "string"
```

<!-- Source PDF page 5 -->
Code        Description                                         Links
},
"document": [
"string"
],
"metadata": [
```json
{
"additionalProp1": {}
}
]
}
]
}
```
**HTTP 400 — Validation error.                                   No links**
application/json
Example Value        Schema
```json
{
"detail": "string"
}
```
**HTTP 401 — Missing, unknown, or revoked API key.               No links**
application/json
Example Value        Schema
```json
{
"detail": "string"
}
```
**HTTP 403 — Key valid but not entitled to this resource.        No links**
application/json
Example Value        Schema
```json
{
"detail": "string"
}
Assistants Chat with assistants and list available assistants.
```
#### `GET /assistants`

List assistants

<!-- Source PDF page 6 -->
Friendly alias for GET /assistants/models .
Parameters                                                     Try it out
Code         Description                                           Links
**HTTP 200 — List of models in the OpenAI models.list shape.       No links**
application/json
Example Value     Schema
```json
{
"data": [
{
"id": "string",
"name": "string",
"object": "model",
"created": 0,
"owned_by": "ica",
"info": {
"meta": {
"description": "string",
"tags": [
"string"
]
}
}
}
]
}
```
**HTTP 401 — Missing, unknown, or revoked API key.                 No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```

<!-- Source PDF page 7 -->
#### `GET /assistants/models`

List assistants (OpenAI-compatible)
OpenAI-compatible models.list endpoint. Same response as GET /assistants .
Parameters                                                                   Try it out
Code         Description                                                         Links
**HTTP 200 — List of models in the OpenAI models.list shape.                     No links**
application/json
Example Value     Schema
```json
{
"data": [
{
"id": "string",
"name": "string",
"object": "model",
"created": 0,
"owned_by": "ica",
"info": {
"meta": {
"description": "string",
"tags": [
"string"
]
}
}
}
]
}
```
**HTTP 401 — Missing, unknown, or revoked API key.                               No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```

<!-- Source PDF page 8 -->
#### `POST /assistants/chat/completions`

Assistant chat completion
Generate a chat completion using an assistant model.
Parameters                                                                       Try it out
Request body required                                                application/json
Examples:
Plain chat
Example Value   Schema
```json
{
"model": "agent-finance-helper",
"messages": [
{
"role": "user",
"content": "Summarise our Q1 spend."
}
],
"stream": false
}
```
Code          Description                                                               Links
**HTTP 200 — OpenAI-compatible chat completion.                                        No links**
application/json
Example Value     Schema
```json
{
"id": "chatcmpl-abc123",
"object": "chat.completion",
"created": 1715000000,
"model": "string",
"choices": [
{
"index": 0,
"finish_reason": "stop",
"message": {
"role": "system",
"content": "string"
```

<!-- Source PDF page 9 -->
Code   Description                                    Links
}
}
],
"usage": {
"prompt_tokens": 0,
"completion_tokens": 0,
"total_tokens": 0
},
"sources": [
```json
{
"source": {
"name": "string"
},
"document": [
"string"
],
"metadata": [
{
"additionalProp1": {}
}
]
}
]
}
```
**HTTP 400 — Validation error.                              No links**
application/json
Example Value   Schema
```json
{
"detail": "string"
}
```
**HTTP 401 — Missing, unknown, or revoked API key.          No links**
application/json
Example Value   Schema
```json
{
"detail": "string"
}
```
**HTTP 403 — Key valid but not entitled to this resource.   No links**
application/json
Example Value   Schema
```json
{
"detail": "string"
}
```

<!-- Source PDF page 10 -->
Chat Models Chat with raw models and list available chat models.
#### `GET /chat-models`

List chat models
Friendly alias for GET /chat-models/models .
Parameters                                                        Try it out
Code         Description                                              Links
**HTTP 200 — List of models in the OpenAI models.list shape.          No links**
application/json
Example Value     Schema
```json
{
"data": [
{
"id": "string",
"name": "string",
"object": "model",
"created": 0,
"owned_by": "ica",
"info": {
"meta": {
"description": "string",
"tags": [
"string"
]
}
}
}
]
}
```
**HTTP 401 — Missing, unknown, or revoked API key.                    No links**
application/json
Example Value     Schema

<!-- Source PDF page 11 -->
Code         Description                                                          Links
```json
{
"detail": "string"
}
```
#### `GET /chat-models/models`

List chat models (OpenAI-compatible)
OpenAI-compatible models.list endpoint. Same response as GET /chat-models .
Parameters                                                                    Try it out
Code         Description                                                          Links
**HTTP 200 — List of models in the OpenAI models.list shape.                      No links**
application/json
Example Value     Schema
```json
{
"data": [
{
"id": "string",
"name": "string",
"object": "model",
"created": 0,
"owned_by": "ica",
"info": {
"meta": {
"description": "string",
"tags": [
"string"
]
}
}
}
]
}
```
**HTTP 401 — Missing, unknown, or revoked API key.                                No links**
application/json

<!-- Source PDF page 12 -->
Code          Description                                                            Links
Example Value     Schema
```json
{
"detail": "string"
}
```
#### `POST /chat-models/chat/completions`

Chat model completion
Parameters                                                                    Try it out
Request body required                                             application/json
Examples:
Plain chat
Example Value   Schema
```json
{
"model": "agent-finance-helper",
"messages": [
{
"role": "user",
"content": "Summarise our Q1 spend."
}
],
"stream": false
}
```
Code          Description                                                            Links
**HTTP 200 — OpenAI-compatible chat completion.                                     No links**
application/json
Example Value     Schema
```json
{
"id": "chatcmpl-abc123",
"object": "chat.completion",
"created": 1715000000,
```

<!-- Source PDF page 13 -->
Code   Description                                    Links
"model": "string",
"choices": [
```json
{
"index": 0,
"finish_reason": "stop",
"message": {
"role": "system",
"content": "string"
}
}
],
"usage": {
"prompt_tokens": 0,
"completion_tokens": 0,
"total_tokens": 0
},
"sources": [
{
"source": {
"name": "string"
},
"document": [
"string"
],
"metadata": [
{
"additionalProp1": {}
}
]
}
]
}
```
**HTTP 400 — Validation error.                              No links**
application/json
Example Value   Schema
```json
{
"detail": "string"
}
```
**HTTP 401 — Missing, unknown, or revoked API key.          No links**
application/json
Example Value   Schema
```json
{
"detail": "string"
}
```
**HTTP 403 — Key valid but not entitled to this resource.   No links**
application/json
Example Value   Schema

<!-- Source PDF page 14 -->
Code          Description                                                                        Links
```json
{
"detail": "string"
}
Digital Workforce Chat with digital workers and list available digital workers.
Create and manage retrieval collections (knowledge
bases) of files. Reference a collection in a chat
Document Collections                      completion to enable retrieval-augmented generation
across all of its files.
```
#### `DELETE /document-collections/{id}`

Delete a document collection
#### `GET /document-collections`

List document collections
#### `GET /document-collections/{id}`

Get a document collection (with files)
#### `POST /document-collections`

Create a document collection
#### `POST /document-collections/{id}/file/add`

Attach a file to a collection
#### `POST /document-collections/{id}/file/remove`

Detach a file from a collection
Files Upload, list, retrieve, and delete files. Uploaded files can be referenced inline in chat
completions or attached to document collections.
#### `DELETE /files/{file_id}`

Delete a file
#### `GET /files`

List your files
#### `GET /files/{file_id}`

Get file metadata
#### `POST /files`

Upload a file
Tools Create, discover and invoke available MCP (Model Context Protocol) tool servers.

<!-- Source PDF page 15 -->
#### `DELETE /tools/{id}`

Delete an MCP tool server
Delete a team-owned MCP server. Tears down the ContextForge gateway and virtual server, removes
the OpenWebUI tool-server connection, drops visibility rows, and deletes the registry record. Only
servers owned by your team can be deleted.
Parameters                                                                            Try it out
Name               Description
id * required      The server record id (the id from POST /tools or GET /tools ).
string
(path)
id
Code             Description                                                              Links
**HTTP 200 — Server deleted successfully.                                             No links**
application/json
Example Value     Schema
```json
{
"status": "deleted"
}
```
**HTTP 401 — Missing, unknown, or revoked API key.                                    No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```
**HTTP 403 — Server is not owned by your team.                                        No links**
application/json

<!-- Source PDF page 16 -->
Code         Description                                                                    Links
Example Value     Schema
```json
{
"detail": "string"
}
```
**HTTP 404 — Resource not found.                                                            No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```
#### `GET /tools`

List MCP tool servers
Lists the MCP tool servers visible to your API key: all public servers plus your team's own servers.
Each entry includes a ready-to-use connection config — paste it into a standard MCP client (MCP
Inspector, Claude Code/Desktop, opencode) and replace the bearer placeholder with your developer
API key.
The per-server tools list is omitted by default; pass ?return_tools=true to include it.
Parameters                                                                              Try it out
Name           Description
return_tools Include each server's tools array in the response.
boolean      Default value : false
(query)            false
Code         Description                                                                    Links
**HTTP 200 — List of MCP servers visible to the caller.                                     No links**
application/json

<!-- Source PDF page 17 -->
Code        Description                                                                  Links
Example Value      Schema
```json
[
{
"id": "string",
"name": "string",
"description": "string",
"connection": {
"type": "http",
"url": "string",
"headers": {
"Authorization": "Bearer <YOUR_ICA_API_KEY>"
}
},
"transport": "string",
"toolCount": 0,
"tools": [
{
"id": "string",
"name": "string",
"originalName": "string",
"description": "string"
}
]
}
]
```
**HTTP 400 — Validation error.                                                            No links**
application/json
Example Value      Schema
```json
{
"detail": "string"
}
```
**HTTP 401 — Missing, unknown, or revoked API key.                                        No links**
application/json
Example Value      Schema
```json
{
"detail": "string"
}
```
#### `GET /tools/search`

Search tools
Search across server names, descriptions, and individual tool names/descriptions. Returns the same
shape as GET /tools but with the tools array always populated and filtered to only the tools that

<!-- Source PDF page 18 -->
matched the query. Servers that matched on name or description (but not a specific tool) include their
full tool list.
Parameters                                                                                Try it out
Name             Description
q * required     Search query. Matches against server name, server description, tool name,
string           and tool description (case-insensitive substring).
(query)
q
page             Zero-based page index.
integer          Default value : 0
(query)
0
size             Page size (max 100).
integer          Default value : 20
(query)
20
Code           Description                                                                    Links
**HTTP 200 — Matching MCP servers with tools filtered to the query.                         No links**
application/json
Example Value     Schema
```json
[
{
"id": "string",
"name": "string",
"description": "string",
"connection": {
"type": "http",
"url": "string",
"headers": {
"Authorization": "Bearer <YOUR_ICA_API_KEY>"
}
},
"transport": "string",
"toolCount": 0,
"tools": [
{
"id": "string",
"name": "string",
```

<!-- Source PDF page 19 -->
Code         Description                                                                  Links
"originalName": "string",
"description": "string"
}
]
}
]
**HTTP 400 — Validation error.                                                            No links**
application/json
Example Value         Schema
```json
{
"detail": "string"
}
```
**HTTP 401 — Missing, unknown, or revoked API key.                                        No links**
application/json
Example Value         Schema
```json
{
"detail": "string"
}
```
#### `GET /tools/{cfServerId}/mcp`

Open MCP server-to-client stream (SSE)
Opens the MCP server-to-client Server-Sent Events stream for an established session. Supply the
Mcp-Session-Id returned by the initialize call.
Parameters                                                                            Try it out
Name                          Description
cfServerId * required         The MCP server id from the connection.url in GET /tools .
string                        Clients should treat this as an opaque identifier.
(path)
cfServerId

<!-- Source PDF page 20 -->
Code         Description                                                                   Links
**HTTP 200 — SSE stream of MCP protocol messages.                                          No links**
text/event-stream
Example Value     Schema
string
**HTTP 401 — Missing, unknown, or revoked API key.                                         No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```
**HTTP 404 — Resource not found.                                                           No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```
#### `POST /tools`

Create an MCP tool server
Register a new MCP tool server scoped to your team. For non-OAuth servers, the upstream is
connected immediately — tools are discovered and the server becomes active. For OAuth servers, the
server is created in pending_authorization status and the response includes an
authorizationUrl to complete the OAuth flow.
Parameters                                                                           Try it out
Request body required                                                   application/json

<!-- Source PDF page 21 -->
Examples:
Server with bearer token auth
Example Value   Schema
```json
{
"name": "My Jira Server",
"upstreamUrl": "https://mcp.example.com/jira/mcp",
"description": "Jira issue tracker",
"authType": "bearer",
"authToken": "my-secret-token"
}
```
Code          Description                                 Links
**HTTP 201 — Server created successfully.                No links**
application/json
Example Value     Schema
```json
{
"id": "string",
"name": "string",
"status": "active",
"upstreamUrl": "string",
"authType": "string",
"toolCount": 0,
"url": "string",
"authorizationUrl": "string",
"tools": [
{
"id": "string",
"name": "string",
"originalName": "string",
"description": "string"
}
]
}
```
**HTTP 400 — Validation error.                           No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```

<!-- Source PDF page 22 -->
Code         Description                                                                    Links
**HTTP 401 — Missing, unknown, or revoked API key.                                          No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```
**HTTP 502 — Upstream MCP server or ContextForge failed to provision the                    No links**
gateway/virtual server.
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```
#### `POST /tools/{cfServerId}/mcp`

Invoke MCP server (JSON-RPC)
MCP streamable-HTTP transport. Send a JSON-RPC 2.0 request (e.g. initialize , tools/list ,
tools/call ). The response is either a single JSON body or a Server-Sent Events stream,
depending on the method. The Mcp-Session-Id header is round-tripped for multi-message
sessions.
This is a transparent MCP endpoint — point any standard MCP client at this URL with your developer
API key as the bearer token rather than calling it by hand.
Parameters                                                                            Try it out
Name                       Description
cfServerId * required      The MCP server id from the connection.url in GET /tools .
string                     Clients should treat this as an opaque identifier.
(path)
cfServerId
Request body required                                                    application/json

<!-- Source PDF page 23 -->
Examples:
Initialize an MCP session
Example Value   Schema
```json
{
"jsonrpc": "2.0",
"id": 1,
"method": "initialize",
"params": {
"protocolVersion": "2025-03-26",
"capabilities": {},
"clientInfo": {
"name": "my-agent",
"version": "1.0"
}
}
}
```
Code          Description                                                  Links
**HTTP 200 — JSON-RPC response (single JSON object) or an SSE stream of   No links**
MCP messages.
application/json
Example Value     Schema
```json
{}
```
**HTTP 401 — Missing, unknown, or revoked API key.                        No links**
application/json
Example Value     Schema
```json
{
"detail": "string"
}
```
**HTTP 404 — Resource not found.                                          No links**
application/json

<!-- Source PDF page 24 -->
Code             Description                                                               Links
Example Value     Schema
```json
{
"detail": "string"
}
```
#### `PUT /tools/{id}`

Update an MCP tool server
Update metadata on a team-owned MCP server. Only servers owned by your team can be updated.
Structural fields (upstream URL, CF ids, source) cannot be changed — only display metadata and auth
credentials.
Parameters                                                                           Try it out
Name               Description
id * required      The server record id (the id from POST /tools or GET /tools ).
string
(path)
id
Request body required                                                   application/json
Examples:
Rename a server
Example Value      Schema
```json
{
"name": "My Renamed Server",
"description": "Updated description"
}
```
Code             Description                                                               Links
**HTTP 200 — Server updated successfully.                                              No links**
application/json

<!-- Source PDF page 25 -->
Code   Description                             Links
Example Value   Schema
```json
{
"id": "string",
"name": "string",
"status": "active",
"upstreamUrl": "string",
"authType": "string",
"toolCount": 0,
"url": "string",
"authorizationUrl": "string",
"tools": [
{
"id": "string",
"name": "string",
"originalName": "string",
"description": "string"
}
]
}
```
**HTTP 400 — Validation error.                       No links**
application/json
Example Value   Schema
```json
{
"detail": "string"
}
```
**HTTP 401 — Missing, unknown, or revoked API key.   No links**
application/json
Example Value   Schema
```json
{
"detail": "string"
}
```
**HTTP 403 — Server is not owned by your team.       No links**
application/json
Example Value   Schema
```json
{
"detail": "string"
}
```
**HTTP 404 — Resource not found.                     No links**

<!-- Source PDF page 26 -->
Code           Description                   Links
application/json
Example Value   Schema
```json
{
"detail": "string"
}
```
### Schemas
Error
ChatMessage             {
role*
```json
[...]
content*
[...]
}
FileRef
ChatCompletionRequest
ChatCompletionChoice
Usage
Source
ChatCompletionResponse
```

<!-- Source PDF page 27 -->
Model
ModelsResponse
FileObject
AccessGrant
CollectionCreateRequest
Collection
CollectionWithFiles
CollectionListItem
CollectionList
FileIdForm
McpTool
McpServer
CreateToolServerRequest

<!-- Source PDF page 28 -->
CreateToolServerResponse
UpdateToolServerRequest
