class APIKeyError(Exception):
    pass

class QuotaExceededError(Exception):
    pass

class FileTooLargeError(Exception):
    pass

class AnalysisTimeoutError(Exception):
    pass

class NetworkError(Exception):
    pass