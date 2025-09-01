class Random_Generator:
    def __init__(self, seed: int, A: int, B: int, M: int):
        self.seed = seed
        self.A = A
        self.B = B
        self.M = M

    def setup(self):
        for _ in range(1000):
            self.seed = (self.A * self.seed + self.B) % self.M
        return

    def random(self):
        self.seed = (self.A * self.seed + self.B) % self.M
        return self.seed