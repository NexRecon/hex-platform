"""Install the pinned Argos English-to-Arabic model into this image at build time."""
import os
import tempfile
import urllib.request

from argostranslate import package


MODEL_URL = 'https://argos-net.com/v1/translate-en_ar-1_0.argosmodel'
MAX_MODEL_BYTES = 200_000_000


def main():
    request = urllib.request.Request(MODEL_URL, headers={'User-Agent': 'osint-reporting-image/1.0'})
    descriptor, path = tempfile.mkstemp(suffix='.argosmodel')
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            if response.geturl() != MODEL_URL:
                raise RuntimeError('translation model redirected away from the pinned host')
            expected = int(response.headers.get('Content-Length') or 0)
            if expected > MAX_MODEL_BYTES:
                raise RuntimeError('translation model exceeds the size limit')
            total = 0
            with os.fdopen(descriptor, 'wb') as output:
                while True:
                    chunk = response.read(1_000_000)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_MODEL_BYTES:
                        raise RuntimeError('translation model exceeds the size limit')
                    output.write(chunk)
                    if total and total % 10_000_000 < 1_000_000:
                        print(f'downloaded translation model: {total // 1_000_000} MB', flush=True)
        if total < 1_000_000:
            raise RuntimeError('translation model has an unexpected size')
        package.install_from_path(path)
        # The published EN→AR package includes Stanza data. Use MiniSBD instead
        # to avoid pulling PyTorch, and bake its English sentence model into the image.
        from minisbd.models import get_model_file
        sentence_model = get_model_file('en')
        print(f'installed MiniSBD English boundary model: {sentence_model}', flush=True)
        print(f'installed offline EN→AR model ({total // 1_000_000} MB)', flush=True)
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


if __name__ == '__main__':
    main()
