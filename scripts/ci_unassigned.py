"""Recognize CI jobs that GitHub cancelled because no hosted runner took them.

Such a job never ran a step, so it says nothing about the code. Used by
ci-rerun-unassigned.py and ci-reuse-pr.py.
"""

NOT_ACQUIRED = 'was not acquired by Runner'


def bounded_list(data, key=None):
    items = data[key] if key else data
    # Deliberately decline rather than decide on an incomplete list.
    if len(items) >= 100 or (key and data['total_count'] != len(items)):
        raise ValueError('incomplete API response')
    return items


def never_assigned(job, get):
    """GitHub gave up on the job. A job that a person or a newer run cancelled in
    the queue looks the same, but does not have this annotation."""
    if (job['status'] != 'completed' or job['conclusion'] != 'cancelled'
            or job['runner_name'] or job['steps']):
        return False
    notes = bounded_list(get(f"check-runs/{job['id']}/annotations?per_page=100"))
    return any(NOT_ACQUIRED in (note['message'] or '') for note in notes)


def only_unassigned(run, get):
    """The names of the jobs without a runner, when nothing else is wrong with the
    run. Empty when all is well, or when a job failed, timed out, or was cancelled."""
    jobs = bounded_list(get(f"actions/runs/{run['id']}/jobs?filter=latest&per_page=100"), 'jobs')
    unfinished = [job for job in jobs if job['conclusion'] not in ('success', 'skipped')]
    # Read no annotation when one job already decides.
    if any(job['conclusion'] != 'cancelled' or job['runner_name'] for job in unfinished):
        return []
    if all(never_assigned(job, get) for job in unfinished):
        return [job['name'] for job in unfinished]
    return []
