# Frontend bypass patterns: indirect XSS

Direct `innerHTML = userInput` is rare in reviewed code. The
bypasses arrive through carriers that look like data, not markup:

- **URL schemes**: user-controlled `href`/`src`/`window.location`
  accepting `javascript:` or `data:text/html` — React escapes text
  but does not neutralize a `javascript:` href. Allowlist schemes
  (`https:`, `mailto:`) at the sink.
- **Markdown**: rendered with raw HTML enabled, or link/image URLs
  unvalidated, so a stored post/note becomes stored XSS for every
  reader. Check the renderer's HTML and URL-sanitizer options, not
  just its presence.
- **SVG**: uploaded or user-generated SVG served inline from the app
  origin executes script in that origin. Serve from a separate
  origin, as attachment, or sanitize; `<img>` embedding is safer
  than inline `<object>`/direct navigation.
- **postMessage**: listeners trusting `event.data` without checking
  `event.origin` against exact origins — any embedding/opener page
  can drive the handler (state changes, token requests, navigation).
  Also `targetOrigin: '*'` when sending sensitive data out.
- **Embedded game/iframe content** (Phaser/CrazyGames-shaped):
  DOM-element overlays built with `innerHTML` from player names or
  chat, `iframe` without `sandbox` where untrusted content loads,
  SDK callbacks trusted as authorization for rewards/scores.
- **DOM clobbering / prototype-shaped ids**: user content creating
  named elements that shadow globals the app later reads.

Report when: attacker-controlled content reaches one of these
carriers and executes or navigates in a victim's origin — name the
carrier and whose browser. Skip when: the sink allowlists schemes/
origins, the renderer sanitizes HTML and URLs, uploads are served
off-origin, and message handlers pin exact origins; cite the sink,
not the library name.
