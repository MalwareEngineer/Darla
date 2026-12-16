"""Every task's queue must come from ``task_routes``, not only its decorator.

Celery deprecates the ``queue=`` task attribute and removes it in 6.0.  The
attribute is still set on most tasks, so this pins that ``task_routes`` (or
the default queue) already sends each task to the same place — a task with
``queue=`` but no matching route would be silently re-routed on upgrade.
"""

from __future__ import annotations

import warnings

from darla.celery_app import celery_app


def _routed_queue(name: str, task) -> str:
    for route in celery_app.amqp.router.routes:
        result = route(name, (), {}, {}, task=task)
        if result:
            return result["queue"]
    return celery_app.conf.task_default_queue or "celery"


def test_task_queue_attributes_match_routes():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        celery_app.loader.import_default_modules()

    tasks = {n: t for n, t in celery_app.tasks.items() if n.startswith("darla.")}
    assert tasks, "no darla tasks registered"

    mismatched = {
        name: (task.queue, _routed_queue(name, task))
        for name, task in tasks.items()
        if task.queue and task.queue != _routed_queue(name, task)
    }
    assert not mismatched, f"queue= attr disagrees with task_routes: {mismatched}"
