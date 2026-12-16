# Vendored nghttp2 1.69.0

Source: the `espressif/nghttp` 1.69.0 registry package (`components-file.espressif.com`, from
`espressif/idf-extra-components`, `nghttp/`), which wraps upstream nghttp2 1.69.0 (MIT, see `COPYING`).

Only what PlatformIO builds needs is kept, flattened:

- `lib/*.c`, `lib/*.h`: upstream `lib/` (the 26 sources Espressif's `CMakeLists.txt` compiles, plus headers; unused
  sources are filtered out in `library.json`)
- `lib/includes/nghttp2/nghttp2.h`: public header, `nghttp2ver.h`: from Espressif's `port/include`
- `config.h`: Espressif's `port/private_include/config.h` (nghttp2 does `#include <config.h>` with `HAVE_CONFIG_H`)
- Espressif's `esp_nghttp2_session.h` (4 KiB inbound buffer override) is not used; upstream nghttp2 defaults apply.

Used only by the PlatformIO build (`library.json`, `scripts/pio_build.py`). The ESP-IDF component build uses the
`espressif/nghttp` registry component and the host build fetches upstream nghttp2 through CMake; neither compiles
this directory.
