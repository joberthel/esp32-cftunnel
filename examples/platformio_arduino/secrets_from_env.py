# Pre-build script: turns the environment variables CFT_WIFI_SSID, CFT_WIFI_PASS and CFT_TOKEN into string
# macros of the same names. Nothing secret lives in a file of this project.
# (build_flags = -DX=\"${sysenv.X}\" would break on spaces or quotes in an SSID or password; StringifyMacro escapes
# any value.) Variables that are unset or empty are not defined; src/main.cpp then stops with a clear #error.
# The values end up in the firmware image and in the build directory (compile commands), not in the project.
import os

Import("env")  # noqa: F821

for name in ("CFT_WIFI_SSID", "CFT_WIFI_PASS", "CFT_TOKEN"):
    value = os.environ.get(name, "")
    if value:
        env.Append(CPPDEFINES=[(name, env.StringifyMacro(value))])  # noqa: F821
