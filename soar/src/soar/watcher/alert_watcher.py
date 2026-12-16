from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Callable, Optional

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from soar.models.alert import Alert
from soar.models.outcome import OutcomeStatus, ProcessingResult
from soar.parser import AlertParser, AlertValidationError
from soar.watcher.archive import archive_file

logger = logging.getLogger("soar.watcher")

AlertHandlerFn = Callable[[Alert], Optional[ProcessingResult]]

PROCESSED_DIRNAME = "processed"
REJECTED_DIRNAME = "rejected"
INVALID_GRACE_S = 2.0


def _first_line(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[0] if lines else ""


class AlertFileHandler(FileSystemEventHandler):
    def __init__(
        self,
        parser: AlertParser,
        on_alert: AlertHandlerFn,
        seen_ids: set[str] | None = None,
        watch_dir: str | Path | None = None,
        invalid_grace_s: float = INVALID_GRACE_S,
    ):
        super().__init__()
        self._parser = parser
        self._on_alert = on_alert
        self._seen_ids = seen_ids if seen_ids is not None else set()
        self._invalid_grace_s = invalid_grace_s
        if watch_dir is not None:
            self._watch_dir: Path | None = Path(watch_dir).resolve()
            self._processed_dir: Path | None = self._watch_dir / PROCESSED_DIRNAME
            self._rejected_dir: Path | None = self._watch_dir / REJECTED_DIRNAME
        else:
            self._watch_dir = None
            self._processed_dir = None
            self._rejected_dir = None

    def on_moved(self, event):
        if not event.is_directory and event.dest_path.endswith(".json"):
            self._process(event.dest_path)

    def on_created(self, event):
        if not event.is_directory and event.src_path.endswith(".json"):
            self._process(event.src_path)

    def _is_in_watch_dir(self, path: Path) -> bool:
        if self._watch_dir is None:
            return True
        return path.parent.resolve() == self._watch_dir

    def _process(self, path_str: str) -> None:
        path = Path(path_str)
        if not self._is_in_watch_dir(path):
            logger.debug("Fichier hors du dossier surveillé, ignoré: %s", path)
            return

        try:
            alert = self._parser.parse_file(path)
        except FileNotFoundError:
            logger.debug("Fichier disparu avant lecture: %s", path.name)
            return
        except AlertValidationError as e:
            self._handle_invalid(path, e)
            return
        except OSError as e:
            logger.warning("Impossible de lire %s: %s", path.name, e)
            return
        except Exception:
            logger.exception("Erreur inattendue en lisant %s", path.name)
            return

        if alert.alert_id in self._seen_ids:
            logger.debug("Alerte déjà traitée, ignorée: %s", alert.alert_id)
            self._archive(path, self._processed_dir)
            return

        logger.info(
            "Nouvelle alerte: %s [%s] %s", alert.rule_id, alert.severity, alert.alert_id
        )
        result = self._run_callback(alert)

        if result.status == OutcomeStatus.SUCCESS:
            self._seen_ids.add(alert.alert_id)
            self._archive(path, self._processed_dir)
        elif result.status == OutcomeStatus.REJECTED:
            logger.warning("Alerte %s rejetée: %s", alert.alert_id, result.reason)
            self._archive(path, self._rejected_dir, result.reason)
        else:
            logger.warning("Alerte %s à réessayer: %s", alert.alert_id, result.reason)

    def _run_callback(self, alert: Alert) -> ProcessingResult:
        try:
            result = self._on_alert(alert)
        except Exception:
            logger.exception("Erreur dans le handler pour %s", alert.alert_id)
            return ProcessingResult.retry("exception du callback")
        if result is None:
            return ProcessingResult.success()
        return result

    def _handle_invalid(self, path: Path, error: Exception) -> None:
        if self._watch_dir is None:
            logger.warning("Alerte invalide ignorée %s: %s", path.name, error)
            return

        try:
            age = time.time() - path.stat().st_mtime
        except FileNotFoundError:
            return
        except OSError as e:
            logger.warning("Impossible d'examiner %s: %s", path.name, e)
            return

        if age < self._invalid_grace_s:
            logger.info("Fichier invalide mais récent, rejet différé: %s", path.name)
            return

        reason = "alerte invalide: " + _first_line(str(error))
        logger.warning("Alerte invalide rejetée %s: %s", path.name, reason)
        self._archive(path, self._rejected_dir, reason)

    def _archive(
        self, path: Path, dest_dir: Path | None, reason: str | None = None
    ) -> None:
        if self._watch_dir is None or dest_dir is None:
            return
        try:
            final = archive_file(path, dest_dir, reason)
        except FileNotFoundError:
            logger.debug("Fichier disparu avant archivage: %s", path.name)
        except OSError as e:
            logger.error(
                "Déplacement impossible de %s vers %s: %s", path.name, dest_dir, e
            )
        else:
            logger.info("Fichier archivé: %s -> %s", path.name, final)


class AlertWatcher:
    def __init__(
        self,
        watch_dir: str | Path,
        parser: AlertParser,
        on_alert: AlertHandlerFn,
    ):
        self._watch_dir = Path(watch_dir)
        self._parser = parser
        self._on_alert = on_alert
        self._seen_ids: set[str] = set()
        self._handler = AlertFileHandler(
            parser=parser,
            on_alert=on_alert,
            seen_ids=self._seen_ids,
            watch_dir=self._watch_dir,
        )
        self._observer: Observer | None = None

    def start(self):
        self._watch_dir.mkdir(parents=True, exist_ok=True)
        self._preload_existing()

        self._observer = Observer()
        self._observer.schedule(self._handler, str(self._watch_dir), recursive=False)
        self._observer.start()
        logger.info("Watcher démarré sur %s", self._watch_dir)

    def stop(self):
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            logger.info("Watcher arrêté")

    def _preload_existing(self):
        if not self._watch_dir.exists():
            return
        for f in sorted(self._watch_dir.iterdir()):
            if f.suffix == ".json" and f.is_file():
                self._handler._process(str(f))