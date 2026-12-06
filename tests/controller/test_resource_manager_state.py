import pytest

from siorf.controller.resource_manager import ResourceManager, ResourceState


@pytest.mark.parametrize("memory,cpu,expected", [
    (10, 10, ResourceState.HEALTHY),
    (80, 10, ResourceState.WARNING),
    (92, 10, ResourceState.CRITICAL),
    (10, 96, ResourceState.CRITICAL),
    (99, 10, ResourceState.EXHAUSTED),
    (10, 100, ResourceState.EXHAUSTED),
])
def test_states(memory, cpu, expected):
    manager = ResourceManager()
    metrics = {"system_memory_percent": memory, "system_cpu_percent": cpu}
    assert manager._determine_state(metrics) == expected


def test_exhausted_blocks_even_top_priority(monkeypatch):
    manager = ResourceManager()
    monkeypatch.setattr(manager, "_collect_metrics", lambda: {"system_memory_percent": 99.5, "system_cpu_percent": 5})
    assert manager.can_execute(priority=1.0)[0] is False
    assert manager.get_recommended_delay() == 5.0
