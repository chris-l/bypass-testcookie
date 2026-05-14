# Bypass test-cookie for using APIs

This script is an addon for [mitmproxy](https://mitmproxy.org/) to help you access APIs on servers that use `testcookie-nginx-module` from API clients that normally don't send cookies. It automatically creates the \_test cookie and attach it to every request.

## Features

- Automatically extracts the hashes and creates the cookie.
- Optionally converts non-common HTTP methods to POST requests with the `x-http-method-override` header. (but your server-side scripts have to support that)
- Sets a default User-Agent if none is provided, from a list of popular desktop user-agents

## Prerequisites

- Python 3.x
- mitmproxy
- PyCryptodome library for AES encryption

## Installation

1. Install mitmproxy and PyCryptodome:

2. Start mitmproxy with this addon:
   ```bash
   mitmdump -k -s bypass-testcookie.py --set use_method_override=true -v --mode reverse:<your base url goes here> // the base url should be like https://some-website.com
   ```
   Or you can use the run.sh script like
   ```bash
   ./run.sh https://some-website.com
   ```

3. And access it via http://127.0.0.1:8080

## Configuration

- You can set your own custom User-Agent with the env var `USER_AGENT`
- The addon requires mitmproxy to be run in reverse proxy mode. So, make sure your mitmproxy command includes the `--mode reverse:` option.

## How It Works

1. **User-Agent**: The addon tries to use the User-Agent provided via the environment variable. If none is provided, it fetches a random desktop User-Agent from a GitHub repository.

2. **Response Handling**: When a text/html response is received, the addon searches for specific patterns to extract hashes and the cookie name.

3. **Cookie Generation**: If the hashes are found, the addon uses them to generate a cookie via AES encryption.

4. **Request Modification**: The addon modifies the original request by adding the test cookie and it sets additional headers. And if the `use_method_override` option is enabled, it converts the request 
method to a POST request and sets the `x-http-method-override` header to the actual desired HTTP method.

5. **Error Handling**: If the hashes are not found and no cookie exists, the addon logs an error and shuts down.

## Options

- `use_method_override`: A boolean option that, when enabled, converts requests that are not POST, HEAD, or GET into POST requests with the `x-http-method-override` header.

## Disclaimer

No warranties of any kind.
