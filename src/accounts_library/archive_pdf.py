"""Run one bounded structural check before any archive bytes enter storage."""

import io
import sys


def main() -> None:
    if sys.platform == "linux":
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
        resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    from pypdf import PdfReader
    from pypdf.errors import DependencyError, WrongPasswordError

    reader = PdfReader(io.BytesIO(sys.stdin.buffer.read((32 << 20) + 1)))
    if reader.is_encrypted:
        try:
            if not reader.decrypt(""):
                sys.stdout.write("restricted")
                return
        except (DependencyError, WrongPasswordError):
            sys.stdout.write("restricted")
            return
    if 0 < len(reader.pages) <= 2000 and all(page.get("/Type") == "/Page" for page in reader.pages):
        sys.stdout.write("valid")


if __name__ == "__main__":
    main()
