from pathlib import PurePosixPath

MAX_UPLOAD_BYTES = 10 * 1024 * 1024

# Сигнатуры: первые байты файла однозначно показывают его реальный тип
SIGNATURES = {
    "application/pdf": b"%PDF-",
    "image/png": b"\x89PNG\r\n\x1a\n",
    "image/jpeg": b"\xff\xd8\xff",
}

ALLOWED_EXTENSIONS = {
    "application/pdf": {".pdf"},
    "image/png": {".png"},
    "image/jpeg": {".jpg", ".jpeg"},
}


def detect_content_type(header: bytes) -> str | None:
    for content_type, signature in SIGNATURES.items():
        if header.startswith(signature):
            return content_type
    return None


def safe_filename(name: str | None) -> str:
    # Оставляем только последнюю часть пути и убираем управляющие символы
    cleaned = PurePosixPath((name or "").replace("\\", "/")).name
    cleaned = "".join(ch for ch in cleaned if ch.isprintable())
    return cleaned[:255] or "unnamed"


def extension_matches(filename: str, content_type: str) -> bool:
    return PurePosixPath(filename.lower()).suffix in ALLOWED_EXTENSIONS[content_type]
