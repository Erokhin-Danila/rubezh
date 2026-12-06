class RbzError(Exception):
    """Ошибка в тексте правил: строка и столбец считаются с 1."""

    def __init__(self, msg: str, line: int = 0, col: int = 0, src: str = ""):
        self.msg, self.line, self.col, self.src = msg, line, col, src
        super().__init__(self.__str__())

    def __str__(self) -> str:
        where = f"{self.src or 'строка'}:{self.line}:{self.col}: " if self.line else ""
        return where + self.msg
