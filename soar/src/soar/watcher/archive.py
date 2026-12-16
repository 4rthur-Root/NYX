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
    L'ordre est : lien, écriture du motif, suppression de la source. Si une
    des deux dernières étapes échoue, le lien et le motif sont retirés, la
    source reste en place et l'exception est relancée : un fichier présent
    dans `dest_dir` a donc toujours son motif. Renvoie le chemin final.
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

    created = [candidate]
    if reason is not None:
        created.append(_reason_path(candidate))

    if reason is not None:
        try:
            _write_reason(candidate, reason)
        except OSError:
            _discard(created)
            raise

    try:
        os.unlink(src)
    except FileNotFoundError:
        pass
    except OSError:
        _discard(created)
        raise

    return candidate


def _reason_path(archived: Path) -> Path:
    return archived.with_name(archived.name + ".reason")


def _write_reason(archived: Path, reason: str) -> None:
    _reason_path(archived).write_text(reason + "\n", encoding="utf-8")


def _discard(paths: list[Path]) -> None:
    for p in paths:
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
        except OSError:
            logger.error("Fichier résiduel non supprimé: %s", p)