from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Optional

logger = logging.getLogger("soar.watcher.archive")


def archive_file(src: Path, dest_dir: Path, reason: Optional[str] = None) -> Path:
    """Déplace `src` dans `dest_dir` sans jamais écraser un fichier existant.

    `os.link` échoue avec FileExistsError si la cible existe : c'est ce qui
    rend la création atomique (contrairement à `os.rename`, qui écrase).
    Renvoie le chemin final. Si la suppression de la source échoue, la copie
    créée est retirée et l'exception est relancée : le fichier reste en place.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)

    stamp = time.strftime("%Y%m%dT%H%M%S")
    candidate = dest_dir / src.name
    counter = 0
    while True:
        try:
            os.link(src, candidate)
            break
        except FileExistsError:
            counter += 1
            candidate = dest_dir / f"{src.stem}.{stamp}-{counter}{src.suffix}"

    try:
        os.unlink(src)
    except FileNotFoundError:
        pass
    except OSError:
        try:
            os.unlink(candidate)
        except OSError:
            logger.error("Copie résiduelle non supprimée: %s", candidate)
        raise

    if reason is not None:
        try:
            _write_reason(candidate, reason)
        except OSError as e:
            logger.warning("Impossible d'écrire le motif pour %s: %s", candidate.name, e)

    return candidate


def _write_reason(archived: Path, reason: str) -> None:
    reason_path = archived.with_name(archived.name + ".reason")
    reason_path.write_text(reason + "\n", encoding="utf-8")