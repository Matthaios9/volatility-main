
import os
import struct
import sys


def seekread(f, offset=None, length=0, relative=True):
    if offset is not None:
        f.seek(offset, [0, 1, 2][relative])
    if length:
        return f.read(length)
    return None


def parse_pbzx(pbzx_path):
    section = 0
    xar_out_path = f"{pbzx_path}.part{section:02d}.cpio.xz"
    with open(pbzx_path, "rb") as f:
        magic = seekread(f, length=4)
        if magic != "pbzx":
            raise RuntimeError("Error: Not a pbzx file")
        flags = seekread(f, length=8)
        flags = struct.unpack(">Q", flags)[0]
        while flags & (1 << 24):
            with open(xar_out_path, "wb") as xar_f:
                xar_f.seek(0, os.SEEK_END)
                flags = seekread(f, length=8)
                flags = struct.unpack(">Q", flags)[0]
                f_length = seekread(f, length=8)
                f_length = struct.unpack(">Q", f_length)[0]
                xzmagic = seekread(f, length=6)
                if xzmagic != "\xfd7zXZ\x00":
                    seekread(f, offset=-6, length=0)
                    f_content = seekread(f, length=f_length)
                    section += 1
                    decomp_out = f"{pbzx_path}.part{section:02d}.cpio"
                    with open(decomp_out, "wb") as g:
                        g.write(f_content)
                    section += 1
                    xar_out_path = f"{pbzx_path}.part{section:02d}.cpio.xz"
                else:
                    f_length -= 6
                    f_content = seekread(f, length=f_length)
                    tail = seekread(f, offset=-2, length=2)
                    xar_f.write(xzmagic)
                    xar_f.write(f_content)
                    if tail != "YZ":
                        raise RuntimeError("Error: Footer is not xar file footer")


def main():
    parse_pbzx(sys.argv[1])
    print(
        "Now xz decompress the .xz chunks, then 'cat' them all together in order into a single new.cpio file"
    )


if __name__ == "__main__":
    main()
