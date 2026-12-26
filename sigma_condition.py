"""
Sigma condition parser for CyberThreatX.

Turns a condition such as ``selection and not 1 of filter_*`` into a function that takes the
result of every selection and returns True or False.

Precedence, from strongest to weakest: parentheses, ``X of``, ``not``, ``and``, ``or``.
"""

import re
from fnmatch import fnmatchcase
from typing import Callable, Dict, Iterable, List, Union

Results = Dict[str, bool]
Evaluator = Callable[[Results], bool]

_TOKEN = re.compile(r'\s*(\(|\)|[\w*?.\-]+)')
_KEYWORDS = {'and', 'or', 'not', 'of', '(', ')'}


class SigmaConditionError(ValueError):
    """Raised when a condition is malformed or uses syntax that is not supported."""


def _tokenize(condition: str) -> List[str]:
    tokens, position, text = [], 0, condition.strip()
    while position < len(text):
        match = _TOKEN.match(text, position)
        if not match:
            raise SigmaConditionError(f"Unsupported syntax near '{text[position:].strip()}'")
        tokens.append(match.group(1).lower())
        position = match.end()
    return tokens


class _Parser:
    """Recursive descent parser: one method per precedence level."""

    def __init__(self, tokens: List[str], names: Iterable[str]):
        self.tokens = tokens
        self.position = 0
        self.names = {name.lower(): name for name in names}

    def parse(self) -> Evaluator:
        evaluator = self._or()
        if self._peek():
            raise SigmaConditionError(f"Unexpected '{self._peek()}'")
        return evaluator

    def _peek(self, offset: int = 0) -> str:
        index = self.position + offset
        return self.tokens[index] if index < len(self.tokens) else ''

    def _next(self) -> str:
        token = self._peek()
        if not token:
            raise SigmaConditionError("Condition ended unexpectedly")
        self.position += 1
        return token

    def _or(self) -> Evaluator:
        terms = [self._and()]
        while self._peek() == 'or':
            self._next()
            terms.append(self._and())
        return terms[0] if len(terms) == 1 else lambda results: any(term(results) for term in terms)

    def _and(self) -> Evaluator:
        terms = [self._not()]
        while self._peek() == 'and':
            self._next()
            terms.append(self._not())
        return terms[0] if len(terms) == 1 else lambda results: all(term(results) for term in terms)

    def _not(self) -> Evaluator:
        if self._peek() == 'not':
            self._next()
            term = self._not()
            return lambda results: not term(results)
        return self._term()

    def _term(self) -> Evaluator:
        token = self._next()
        if token == '(':
            evaluator = self._or()
            if self._next() != ')':
                raise SigmaConditionError("Missing ')'")
            return evaluator
        if self._peek() == 'of' and (token in ('all', 'any') or token.isdigit()):
            self._next()
            return self._quantifier(token, self._next())
        if token in _KEYWORDS:
            raise SigmaConditionError(f"Unexpected '{token}'")
        if token not in self.names:
            raise SigmaConditionError(f"Unknown selection '{token}'")
        name = self.names[token]
        return lambda results: results[name]

    def _quantifier(self, quantity: str, pattern: str) -> Evaluator:
        if pattern == 'them':
            # Sigma leaves out selections whose name starts with an underscore.
            matched = [name for key, name in self.names.items() if not key.startswith('_')]
        else:
            matched = [name for key, name in self.names.items() if fnmatchcase(key, pattern)]
        if not matched:
            raise SigmaConditionError(f"No selection matches '{pattern}'")
        if quantity == 'all':
            return lambda results: all(results[name] for name in matched)
        needed = 1 if quantity == 'any' else int(quantity)
        if needed < 1:
            raise SigmaConditionError("'0 of' is not supported")
        return lambda results: sum(results[name] for name in matched) >= needed


def compile_condition(condition: Union[str, List[str]], names: Iterable[str]) -> Evaluator:
    """
    Compile a Sigma condition.

    Args:
        condition: Condition string, or a list of them (any one may match)
        names: Selection names defined by the rule

    Returns:
        Function taking {selection name: bool} and returning the rule's result

    Raises:
        SigmaConditionError: the condition is malformed or names an unknown selection
    """
    names = list(names)
    conditions = condition if isinstance(condition, list) else [condition]
    if not conditions:
        raise SigmaConditionError("Condition is empty")
    evaluators = [_Parser(_tokenize(str(item)), names).parse() for item in conditions]
    return lambda results: any(evaluator(results) for evaluator in evaluators)
