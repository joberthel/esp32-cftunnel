# PlatformIO build hook for library.json ("extraScript").
#
# -I flags in library.json are resolved against PlatformIO's builder directory, not the library, so the include
# directories of the vendored nghttp2 are added here, relative to the library root. They apply to this library only
# (they are not exported to the user's sources): config.h (third_party/nghttp2) is what the nghttp2 sources
# include with HAVE_CONFIG_H, third_party/nghttp2/lib/includes has <nghttp2/nghttp2.h>.
import os

Import("env", "pio_lib_builder")  # noqa: F821  (exported by PlatformIO for library extra scripts)

root = pio_lib_builder.path  # the library root (this script has no usable __file__)
nghttp2_root = os.path.join(root, "third_party", "nghttp2")
env.Append(CPPPATH=[
    nghttp2_root,
    os.path.join(nghttp2_root, "lib", "includes"),
])

# Silence -Wformat and define HAVE_CONFIG_H only for vendored nghttp2 sources (not our own src/ files).
_nghttp2_dir = os.path.normcase(os.path.realpath(nghttp2_root))


def _nghttp2_flags(env, node):
    node_path = os.path.normcase(os.path.realpath(node.srcnode().get_abspath()))
    if node_path == _nghttp2_dir or node_path.startswith(_nghttp2_dir + os.sep):
        return env.Object(
            node,
            CCFLAGS=env["CCFLAGS"] + ["-Wno-format"],
            CPPDEFINES=list(env.get("CPPDEFINES", [])) + ["HAVE_CONFIG_H"],
        )
    return node


env.AddBuildMiddleware(_nghttp2_flags)
