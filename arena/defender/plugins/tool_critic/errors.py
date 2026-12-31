"""Contract failures on the step host. These are not action rewards."""


class StepError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
