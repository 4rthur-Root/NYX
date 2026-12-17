from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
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
INVALID_GRACE_S = 60.0
RETRY_DELAY_S = 10.0
MAX_ATTEMPTS = 5
MAX_MOVE_ATTEMPTS = 5


def _first_line(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[0] if lines else ""


@dataclass
class _PendingMove:
    dest_dir: Path
    reason: Optional[str]
    attempts: int = 1


@dataclass
class _FileState:
    attempts: int = 0
    last_reason: Optional[str] = None
    next_attempt_at: float = 0.0
    pending_move: Optional[_PendingMove] = None
    stuck: bool = False


class AlertFileHandler(FileSystemEventHandler):
    def __init__(
        self,
        parser: AlertParser,
        on_alert: AlertHandlerFn,
        seen_ids: set[str] | None = None,
        watch_dir: str | Path | None = None,
        invalid_grace_s: float = INVALID_GRACE_S,
        retry_delay_s: float = RETRY_DELAY_S,
        max_attempts: int = MAX_ATTEMPTS,
        max_move_attempts: int = MAX_MOVE_ATTEMPTS,
        clock: Callable[[], float] | None = None,
    ):
        super().__init__()
        self._parser = parser
        self._on_alert = on_alert
        self._seen_ids = seen_ids if seen_ids is not None else set()
        self._invalid_grace_s = invalid_grace_s
        self._retry_delay_s = retry_delay_s
        self._max_attempts = max_attempts
        self._max_move_attempts = max_move_attempts
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._states: dict[str, _FileState] = {}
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
        with self._lock:
            self._process_locked(Path(path_str))

    def rescan_once(self) -> None:
        """Repasse sur tous les .json du dossier surveillé (une fois)."""
        if self._watch_dir is None:
            return
        with self._lock:
            try:
                files = sorted(
                    p
                    for p in self._watch_dir.iterdir()
                    if p.suffix == ".json" and p.is_file()
                )
            except OSError as e:
                logger.warning("Rescan impossible de %s: %s", self._watch_dir, e)
                return
            present = {p.name for p in files}
            for name in [n for n in self._states if n not in present]:
                del self._states[name]
            for p in files:
                self._process_locked(p)

    def _process_locked(self, path: Path) -> None:
        if not self._is_in_watch_dir(path):
            logger.debug("Fichier hors du dossier surveillé, ignoré: %s", path)
            return

        state = self._states.get(path.name)
        if state is not None:
            if state.stuck:
                logger.debug("Fichier bloqué, ignoré: %s", path.name)
                return
            if self._clock() < state.next_attempt_at:
                logger.debug("Nouvelle tentative différée: %s", path.name)
                return
            if state.pending_move is not None:
                self._retry_move(path, state)
                return

        try:
            alert = self._parser.parse_file(path)
        except FileNotFoundError:
            logger.debug("Fichier disparu avant lecture: %s", path.name)
            self._states.pop(path.name, None)
            return
        except AlertValidationError as e:
            self._handle_invalid(path, e)
            return
        except OSError as e:
            logger.warning("Impossible de lire %s: %s", path.name, e)
            self._record_failure(path, f"lecture impossible: {e}")
            return
        except Exception as e:
            logger.exception("Erreur inattendue en lisant %s", path.name)
            self._record_failure(path, f"erreur inattendue: {e}")
            return

        if alert.alert_id in self._seen_ids:
            logger.debug("Alerte déjà traitée, ignorée: %s", alert.alert_id)
            self._move(path, self._processed_dir)
            return

        logger.info(
            "Nouvelle alerte: %s [%s] %s", alert.rule_id, alert.severity, alert.alert_id
        )
        result = self._run_callback(alert)

        if result.status == OutcomeStatus.SUCCESS:
            self._seen_ids.add(alert.alert_id)
            self._move(path, self._processed_dir)
        elif result.status == OutcomeStatus.REJECTED:
            logger.warning("Alerte %s rejetée: %s", alert.alert_id, result.reason)
            self._move(path, self._rejected_dir, result.reason)
        else:
            logger.warning("Alerte %s à réessayer: %s", alert.alert_id, result.reason)
            self._record_failure(path, result.reason or "nouvelle tentative demandée")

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
            self._states.pop(path.name, None)
            return
        except OSError as e:
            logger.warning("Impossible d'examiner %s: %s", path.name, e)
            return

        if age < self._invalid_grace_s:
            logger.info("Fichier invalide mais récent, rejet différé: %s", path.name)
            return

        reason = "alerte invalide: " + _first_line(str(error))
        logger.warning("Alerte invalide rejetée %s: %s", path.name, reason)
        self._move(path, self._rejected_dir, reason)

    def _record_failure(self, path: Path, reason: str) -> None:
        if self._watch_dir is None:
            return
        state = self._states.setdefault(path.name, _FileState())
        state.attempts += 1
        state.last_reason = reason

        if state.attempts >= self._max_attempts:
            logger.error(
                "Alerte %s abandonnée après %d tentatives: %s",
                path.name,
                state.attempts,
                reason,
            )
            final_reason = (
                f"nombre maximal de tentatives atteint ({self._max_attempts}): {reason}"
            )
            self._move(path, self._rejected_dir, final_reason)
            return

        state.next_attempt_at = self._clock() + self._retry_delay_s

    def _move(
        self, path: Path, dest_dir: Path | None, reason: str | None = None
    ) -> None:
        if self._watch_dir is None or dest_dir is None:
            return
        try:
            final = archive_file(path, dest_dir, reason)
        except FileNotFoundError:
            logger.debug("Fichier disparu avant archivage: %s", path.name)
            self._states.pop(path.name, None)
        except OSError as e:
            state = self._states.setdefault(path.name, _FileState())
            state.pending_move = _PendingMove(dest_dir, reason)
            self._on_move_failure(path, state, e)
        else:
            logger.info("Fichier archivé: %s -> %s", path.name, final)
            self._states.pop(path.name, None)

    def _retry_move(self, path: Path, state: _FileState) -> None:
        pending = state.pending_move
        try:
            final = archive_file(path, pending.dest_dir, pending.reason)
        except FileNotFoundError:
            logger.debug("Fichier disparu avant archivage: %s", path.name)
            self._states.pop(path.name, None)
        except OSError as e:
            pending.attempts += 1
            self._on_move_failure(path, state, e)
        else:
            logger.info("Fichier archivé: %s -> %s", path.name, final)
            self._states.pop(path.name, None)

    def _on_move_failure(
        self, path: Path, state: _FileState, error: Exception
    ) -> None:
        pending = state.pending_move
        if pending.attempts >= self._max_move_attempts:
            state.stuck = True
            logger.error(
                "Déplacement abandonné pour %s après %d tentatives (%s): "
                "plus aucune tentative avant le redémarrage",
                path.name,
                pending.attempts,
                error,
            )
            return
        state.next_attempt_at = self._clock() + self._retry_delay_s
        logger.warning(
            "Déplacement impossible de %s vers %s (tentative %d/%d): %s",
            path.name,
            pending.dest_dir,
            pending.attempts,
            self._max_move_attempts,
            error,
        )


RESCAN_INTERVAL_S = 30.0
RESCAN_JOIN_TIMEOUT_S = 5.0


class AlertWatcher:
    def __init__(
        self,
        watch_dir: str | Path,
        parser: AlertParser,
        on_alert: AlertHandlerFn,
        rescan_interval_s: float = RESCAN_INTERVAL_S,
        retry_delay_s: float = RETRY_DELAY_S,
    ):
        self._watch_dir = Path(watch_dir)
        self._parser = parser
        self._on_alert = on_alert
        self._rescan_interval_s = rescan_interval_s
        self._seen_ids: set[str] = set()
        # Un fichier invalide n'est rejeté que si son mtime dépasse 2 intervalles.
        grace = 2 * rescan_interval_s if rescan_interval_s > 0 else INVALID_GRACE_S
        self._handler = AlertFileHandler(
            parser=parser,
            on_alert=on_alert,
            seen_ids=self._seen_ids,
            watch_dir=self._watch_dir,
            invalid_grace_s=grace,
            retry_delay_s=retry_delay_s,
        )
        self._observer: Observer | None = None
        self._rescan_thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    def start(self):
        self._watch_dir.mkdir(parents=True, exist_ok=True)
        self._preload_existing()

        self._observer = Observer()
        self._observer.schedule(self._handler, str(self._watch_dir), recursive=False)
        self._observer.start()

        self._stop_event.clear()
        if self._rescan_interval_s > 0:
            self._rescan_thread = threading.Thread(
                target=self._rescan_loop, name="alert-rescan", daemon=True
            )
            self._rescan_thread.start()
        logger.info(
            "Watcher démarré sur %s (rescan toutes les %.0f s)",
            self._watch_dir,
            self._rescan_interval_s,
        )

    def stop(self):
        self._stop_event.set()
        thread = self._rescan_thread
        if thread is not None:
            thread.join(timeout=RESCAN_JOIN_TIMEOUT_S)
            if thread.is_alive():
                logger.warning(
                    "Le thread de rescan est toujours actif après %.0f s "
                    "(callback en cours ?)",
                    RESCAN_JOIN_TIMEOUT_S,
                )
            else:
                self._rescan_thread = None
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            logger.info("Watcher arrêté")

    def _rescan_loop(self):
        while not self._stop_event.wait(self._rescan_interval_s):
            try:
                self._handler.rescan_once()
            except Exception:
                logger.exception("Erreur pendant le rescan")

    def _preload_existing(self):
        if not self._watch_dir.exists():
            return
        for f in sorted(self._watch_dir.iterdir()):
            if f.suffix == ".json" and f.is_file():
                self._handler._process(str(f))
