
import os
import sys
from importlib.util import find_spec

import sphinx.ext.apidoc


def setup(app):
    volatility_directory = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "volatility3")
    )

    source_dir = os.path.abspath(os.path.dirname(__file__))
    sphinx.ext.apidoc.main(
        ["-e", "-M", "-f", "-T", "-o", source_dir, volatility_directory]
    )

    for dir, _, files in os.walk(os.path.dirname(__file__)):
        for filename in files:
            if (
                filename.startswith("volatility3.framework.plugins")
                and filename != "volatility3.framework.plugins.rst"
            ):
                new_filename = filename.replace(
                    "volatility3.framework.plugins", "volatility3.plugins"
                )

                replace_string = b"Submodules\n----------\n\n.. toctree::\n\n"
                submodules = replace_string

                if os.path.exists(os.path.join(dir, new_filename)):
                    with open(os.path.join(dir, new_filename), "rb") as newfile:
                        data = newfile.read()
                        index = data.find(replace_string)
                        if index > -1:
                            submodules = data[index:]

                with open(os.path.join(dir, new_filename), "wb") as newfile:
                    with open(os.path.join(dir, filename), "rb") as oldfile:
                        line = oldfile.read()
                        correct_plugins = line.replace(
                            b"volatility3.framework.plugins", b"volatility3.plugins"
                        )
                        correct_submodules = correct_plugins.replace(
                            replace_string, submodules
                        )
                        newfile.write(correct_submodules)
                    os.remove(os.path.join(dir, filename))
            elif filename == "volatility3.framework.rst":
                with open(os.path.join(dir, filename), "rb") as contents:
                    lines = contents.readlines()
                plugins_seen = False
                with open(os.path.join(dir, filename), "wb") as contents:
                    for line in lines:
                        if b"volatility3.framework.plugins" in line:
                            plugins_seen = True
                        if plugins_seen and line == b"":
                            contents.write(b"   volatility3.plugins")
                        contents.write(line)
            elif filename == "volatility3.plugins.rst":
                with open(os.path.join(dir, filename), "rb") as contents:
                    lines = contents.readlines()
                with open(
                    os.path.join(dir, "volatility3.framework.plugins.rst"), "rb"
                ) as contents:
                    real_lines = contents.readlines()

                for line_index in range(len(real_lines)):
                    if b"Submodules" in real_lines[line_index]:
                        break
                else:
                    line_index = len(real_lines)
                submodule_lines = [b"\n"] + real_lines[line_index:]

                plugins_seen = False
                with open(os.path.join(dir, filename), "wb") as contents:
                    for line in lines:
                        contents.write(line)
                    for line in submodule_lines:
                        contents.write(
                            line.replace(
                                b"volatility3.framework.plugins", b"volatility3.plugins"
                            )
                        )

    with open(
        os.path.join(os.path.dirname(__file__), "volatility3.framework.plugins.rst"),
        "rb",
    ) as contents:
        real_lines = contents.readlines()

    with open(
        os.path.join(os.path.dirname(__file__), "volatility3.framework.plugins.rst"),
        "wb",
    ) as contents:
        for line in real_lines:
            if b"volatility3.framework.plugins." not in line:
                contents.write(line)


sys.path.insert(0, os.path.abspath("../.."))

from volatility3.framework import constants


needs_sphinx = "2.0"

extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.doctest",
    "sphinx.ext.napoleon",
    "sphinx.ext.intersphinx",
    "sphinx.ext.todo",
    "sphinx.ext.coverage",
    "sphinx.ext.viewcode",
    "sphinx.ext.autosectionlabel",
]

autosectionlabel_prefix_document = True

if find_spec("sphinx_autodoc_typehints") is not None:
    extensions.append("sphinx_autodoc_typehints")


source_suffix = ".rst"


master_doc = "index"

project = "Volatility 3"
copyright = "2012-2026"

release = constants.PACKAGE_VERSION
version = ".".join(release.split(".")[0:2])



exclude_patterns = []



add_module_names = False


pygments_style = "sphinx"




html_theme = "sphinx_rtd_theme"
html_theme_options = {"logo_only": True}





html_logo = "_static/vol.png"

html_favicon = "_static/favicon.ico"

html_static_path = ["_static"]














htmlhelp_basename = "Volatilitydoc"


latex_elements = {
}

latex_documents = [
    (
        "index",
        "Volatility.tex",
        "Volatility 3 Documentation",
        "",
        "manual",
    ),
]








man_pages = [
    (
        "vol-cli",
        "volatility",
        "Volatility 3 Documentation",
        [],
        1,
    )
]



texinfo_documents = [
    (
        "index",
        "Volatility",
        "Volatility 3 Documentation",
        "",
        "Volatility",
        "Memory forensics framework.",
        "Miscellaneous",
    ),
]





intersphinx_mapping = {"python": ("http://docs.python.org/", None)}


autodoc_default_options = {
    "members": True,
    "inherited-members": True,
    "show-inheritance": True,
}
autoclass_content = "both"
