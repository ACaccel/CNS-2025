from utils import ElgamalKey
from typing import List

class User:
    def __init__(self, user_id: int, key: ElgamalKey, history: List[str] = []):
        self.user_id   : int           = user_id
        self.key       : ElgamalKey    = key
        self.history   : List[str]     = history