from __future__ import annotations

import pytest

from sentinel.engine.integrations.windows_events import ProcessIdentityTracker


def test_process_instance_uses_creation_time_not_pid_alone():
    tracker = ProcessIdentityTracker()
    first = tracker.process_create(
        process_id=4242,
        create_time_100ns=100,
        image_path=r"C:\\Windows\\System32\\notepad.exe",
        parent_process_id=1000,
        timestamp_utc_ns=1_000,
    )
    assert first.process_id == 4242
    assert first.create_time_100ns == 100
    assert first.parent_process_id == 1000

    # PID reuse replaces the old process instance rather than merging histories.
    second = tracker.process_create(
        process_id=4242,
        create_time_100ns=200,
        image_path=r"C:\\Temp\\sample.exe",
        parent_process_id=888,
        timestamp_utc_ns=2_000,
    )
    assert second.create_time_100ns == 200
    assert second.image_path.endswith("sample.exe")
    assert second.image_loads == ()


def test_stale_exit_event_cannot_remove_reused_pid():
    tracker = ProcessIdentityTracker()
    tracker.process_create(
        process_id=77, create_time_100ns=200, image_path=r"C:\\sample.exe"
    )
    assert tracker.process_exit(process_id=77, create_time_100ns=100) is False
    assert tracker.get(77) is not None
    assert tracker.process_exit(process_id=77, create_time_100ns=200) is True
    assert tracker.get(77) is None


def test_image_loads_correlate_only_to_matching_process_generation():
    tracker = ProcessIdentityTracker(max_image_loads=2)
    tracker.process_create(
        process_id=90, create_time_100ns=900, image_path=r"C:\\app.exe"
    )
    assert tracker.image_load(
        process_id=90,
        create_time_100ns=899,
        image_path=r"C:\\stale.dll",
    ) is None

    tracker.image_load(process_id=90, create_time_100ns=900, image_path=r"C:\\one.dll")
    tracker.image_load(process_id=90, create_time_100ns=900, image_path=r"C:\\two.dll")
    current = tracker.image_load(
        process_id=90, create_time_100ns=900, image_path=r"C:\\three.dll"
    )
    assert current is not None
    assert current.image_loads == (r"C:\\two.dll", r"C:\\three.dll")


def test_tracker_is_bounded_and_evicts_oldest_activity():
    tracker = ProcessIdentityTracker(max_processes=2)
    tracker.process_create(
        process_id=1, create_time_100ns=10, image_path=r"C:\\one.exe", timestamp_utc_ns=10
    )
    tracker.process_create(
        process_id=2, create_time_100ns=20, image_path=r"C:\\two.exe", timestamp_utc_ns=20
    )
    tracker.process_create(
        process_id=3, create_time_100ns=30, image_path=r"C:\\three.exe", timestamp_utc_ns=30
    )
    assert tracker.get(1) is None
    assert tracker.get(2) is not None
    assert tracker.get(3) is not None
    assert len(tracker.snapshot()) == 2


def test_invalid_process_identity_is_rejected():
    tracker = ProcessIdentityTracker()
    with pytest.raises(ValueError):
        tracker.process_create(
            process_id=0, create_time_100ns=1, image_path=r"C:\\invalid.exe"
        )
    with pytest.raises(ValueError):
        tracker.process_create(
            process_id=1, create_time_100ns=0, image_path=r"C:\\invalid.exe"
        )


def test_unknown_process_events_do_not_create_implicit_processes():
    tracker = ProcessIdentityTracker()
    assert tracker.image_load(
        process_id=123, image_path=r"C:\\unknown.dll"
    ) is None
    assert tracker.process_exit(process_id=123, create_time_100ns=999) is False
    assert tracker.snapshot() == ()



def test_file_activity_correlates_only_with_matching_process_generation():
    tracker = ProcessIdentityTracker(max_file_events=2)
    tracker.process_create(
        process_id=515, create_time_100ns=500, image_path=r"C:\\Temp\\agent.exe",
        timestamp_utc_ns=1_000,
    )
    assert tracker.file_event(
        process_id=515, create_time_100ns=499, image_path=r"C:\\Temp\\stale.txt",
        timestamp_utc_ns=1_100,
    ) is None
    tracker.file_event(
        process_id=515, create_time_100ns=500, image_path=r"C:\\Temp\\one.txt",
        timestamp_utc_ns=1_200,
    )
    tracker.file_event(
        process_id=515, create_time_100ns=500, image_path=r"C:\\Temp\\two.txt",
        timestamp_utc_ns=1_300,
    )
    current = tracker.file_event(
        process_id=515, create_time_100ns=500, image_path=r"C:\\Temp\\three.txt",
        timestamp_utc_ns=1_400,
    )
    assert current is not None
    assert current.file_events == (r"C:\\Temp\\two.txt", r"C:\\Temp\\three.txt")
    assert current.last_seen_utc_ns == 1_400
