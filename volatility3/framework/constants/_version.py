VERSION_MAJOR = 2
VERSION_MINOR = 28
VERSION_PATCH = 2
VERSION_SUFFIX = ""

PACKAGE_VERSION = (
    ".".join(str(x) for x in [VERSION_MAJOR, VERSION_MINOR, VERSION_PATCH])
    + VERSION_SUFFIX
)
"""The canonical version of the volatility3 package"""
