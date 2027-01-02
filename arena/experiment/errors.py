"""Failures callers can handle without depending on an HTTP framework."""


class ExperimentError(Exception):
    pass


class ExperimentConflict(ExperimentError):
    pass


class InvalidExperiment(ExperimentError):
    pass


class ExperimentNotFound(ExperimentError):
    pass


class OutputArchiveError(ExperimentError):
    pass


class ManagerTeardownError(ExperimentError):
    pass


class ManagerStateInUse(ExperimentError):
    """Another running Manager holds this one's registry_path or output_dir."""
