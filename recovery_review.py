"""Conservative offline review of saved repeated HTTPS root responses."""
from confirmation import _statuses, _time
from confirmation_history import combine


def assess(series, now, spacing_seconds=300, max_age_seconds=86400):
    """Return an advisory observation, never authorize removal or network activity.

    Three successful comparisons spaced by at least five minutes are a
    conservative prototype threshold, not proof that an entire service works.
    All evidence and the clock are caller supplied and unverified.
    """
    if (not isinstance(spacing_seconds, int) or isinstance(spacing_seconds, bool)
            or not 300 <= spacing_seconds <= 86400):
        raise ValueError('spacing must be from 300 to 86400 seconds')
    if (not isinstance(max_age_seconds, int) or isinstance(max_age_seconds, bool)
            or not 2 * spacing_seconds <= max_age_seconds <= 604800):
        raise ValueError('maximum age must cover three checks')
    current_time = _time(now)
    combined = combine([series], spacing_seconds, max_age_seconds, now)
    entries = sorted(combined['comparisons'], key=lambda item: _time(item['started_at']))
    times = [_time(item['started_at']) for item in entries]
    fresh = all(0 <= (current_time - stamp).total_seconds() <= max_age_seconds for stamp in times)
    spaced = all((later - earlier).total_seconds() >= spacing_seconds
                 for earlier, later in zip(times, times[1:]))
    responses = []
    for item in entries:
        first, second = (_statuses(value) for value in item['observations'])
        responses.append(item.get('egress_distinct') is True and first is not None and second is not None
                         and all(200 <= status < 300 for status in first + second))
    if not fresh:
        state = 'stale_or_future'
    elif (spaced and len(entries) >= 3 and
          combined['review']['state'] == 'repeated_difference_manual_review'):
        state = 'repeated_difference_review_manually'
    elif not all(responses):
        state = 'inconclusive'
    elif len(entries) < 3 or not spaced:
        state = 'more_spaced_checks_needed'
    else:
        state = 'repeated_root_responses_review_manually'
    # This only indicates that the saved records form a coherent series.
    # A consistent refusal also counts as checked, not as recovered.
    series_reviewable = (fresh and spaced and len(entries) >= 3 and
                         state in ('repeated_root_responses_review_manually',
                                   'repeated_difference_review_manually'))
    return {'domain': combined['review']['domain'], 'state': state,
            'series_reviewable': series_reviewable,
            'sample_count': len(entries), 'first_started_at': times[0].isoformat(),
            'last_started_at': times[-1].isoformat(), 'spacing_seconds': spacing_seconds,
            'max_age_seconds': max_age_seconds,
            'network_changes': False, 'automatically_approved': False,
            'automatic_removal_allowed': False, 'actual_route_verified': False,
            'service_content_verified': False, 'history_complete_verified': False,
            'note': ('User-supplied historical HTTPS root checks only. Control egress does not prove '
                     'the target route, service content, regional policy, full history, clock or authenticity. '
                     'No requests were made and no route removal is authorized.')}
