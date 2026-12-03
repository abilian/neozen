"""SCIM filter expression parser (RFC 7644 Section 3.4.2.2).

Parses SCIM filter strings like:
    userName eq "alice"
    emails.value sw "user"
    userName eq "alice" and active eq true
    not (userName eq "alice")

Supports operators: eq, ne, co, sw, ew, gt, ge, lt, le, pr
Logical: and, or, not
Grouping: parentheses
Values: strings, numbers, booleans, null

This is a simple recursive-descent parser. Value paths
(`emails[type eq "work"].value`) are not supported: a filter with
brackets is refused.
"""

from __future__ import annotations

import dataclasses
import functools
import re
from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from neozen.core.scim.errors import SCIMFilterError

if TYPE_CHECKING:
    from _typeshed import DataclassInstance


class FilterOp(StrEnum):
    """SCIM filter operators."""

    EQ = "eq"
    NE = "ne"
    CO = "co"  # contains
    SW = "sw"  # starts with
    EW = "ew"  # ends with
    GT = "gt"
    GE = "ge"
    LT = "lt"
    LE = "le"
    PR = "pr"  # present (no value)


# =============================================================================
# AST Node Types
# =============================================================================


@dataclass(frozen=True)
class FilterExpression:
    """Base class for filter AST nodes."""

    def matches(self, item: Any) -> bool:
        """Evaluate the expression against an item. Overridden by subclasses."""
        _ = item
        return False


# The attributes whose case counts (RFC 7643 §3.1); the others' doesn't.
_CASE_EXACT = {"id", "externalid"}


def _eval_string_op(
    op: FilterOp, actual: Any, expected: Any, *, case_exact: bool
) -> bool:
    """Evaluate string-style comparison operators."""
    if op == FilterOp.EQ:
        return _eq(actual, expected, case_exact=case_exact)
    if op == FilterOp.NE:
        return not _eq(actual, expected, case_exact=case_exact)
    actual_text, expected_text = str(actual), str(expected)
    if not case_exact:
        actual_text, expected_text = actual_text.lower(), expected_text.lower()
    if op == FilterOp.CO:
        return expected_text in actual_text
    if op == FilterOp.SW:
        return actual_text.startswith(expected_text)
    if op == FilterOp.EW:
        return actual_text.endswith(expected_text)
    return False


def _eval_comparison_op(op: FilterOp, actual: Any, expected: Any) -> bool:
    """Evaluate ordered comparison operators.

    Raises:
        SCIMFilterError: The value can't be ordered against that attribute.
    """
    if actual is None:
        return False
    try:
        return _ordered(op, actual, _like(actual, expected))
    except (TypeError, ValueError) as e:
        msg = f"Cannot compare {expected!r} with this attribute"
        raise SCIMFilterError(msg) from e


def _like(actual: Any, expected: Any) -> Any:
    """`expected`, read as a datetime if that's what it is compared with."""
    if isinstance(actual, datetime) and isinstance(expected, str):
        return datetime.fromisoformat(expected)
    return expected


def _ordered(op: FilterOp, actual: Any, expected: Any) -> bool:
    if op == FilterOp.GT:
        return bool(actual > expected)
    if op == FilterOp.GE:
        return bool(actual >= expected)
    if op == FilterOp.LT:
        return bool(actual < expected)
    if op == FilterOp.LE:
        return bool(actual <= expected)
    return False


_STRING_OP_SET = {
    FilterOp.EQ,
    FilterOp.NE,
    FilterOp.CO,
    FilterOp.SW,
    FilterOp.EW,
}
_COMPARISON_OP_SET = {FilterOp.GT, FilterOp.GE, FilterOp.LT, FilterOp.LE}


@dataclass(frozen=True)
class SimpleExpression(FilterExpression):
    """A simple comparison: `attr op value`."""

    attribute: str
    op: FilterOp
    value: Any  # str | int | float | bool | None

    def matches(self, item: Any) -> bool:
        """Evaluate the expression against an item.

        `item` can be a dict or an object with attributes.
        """
        values = _get_attr(item, self.attribute)

        # RFC 7644 §3.4.2.2: a multi-valued attribute matches if any of
        # its values does.
        if self.op == FilterOp.PR:
            return any(v is not None and v not in ("", []) for v in values)
        return any(self._compare(v) for v in values if v is not None)

    def _compare(self, actual: Any) -> bool:
        if self.op in _STRING_OP_SET:
            case_exact = self.attribute.lower() in _CASE_EXACT
            return _eval_string_op(self.op, actual, self.value, case_exact=case_exact)
        if self.op in _COMPARISON_OP_SET:
            return _eval_comparison_op(self.op, actual, self.value)
        return False


@dataclass(frozen=True)
class Conjunction(FilterExpression):
    """A logical combination: `left op right` where op is `and`/`or`."""

    op: str  # "and" | "or"
    left: FilterExpression
    right: FilterExpression

    def matches(self, item: Any) -> bool:
        if self.op == "and":
            return _matches(self.left, item) and _matches(self.right, item)
        return _matches(self.left, item) or _matches(self.right, item)


@dataclass(frozen=True)
class Negation(FilterExpression):
    """A logical not."""

    expr: FilterExpression

    def matches(self, item: Any) -> bool:
        return not _matches(self.expr, item)


def _matches(expr: FilterExpression, item: Any) -> bool:
    """Dispatch matching for any FilterExpression subclass."""
    if isinstance(expr, SimpleExpression):
        return expr.matches(item)
    if isinstance(expr, Conjunction):
        return expr.matches(item)
    if isinstance(expr, Negation):
        return expr.matches(item)
    return False


def _get_attr(item: Any, attribute: str) -> list[Any]:
    """The values an attribute path reaches on an item.

    Supports dotted access (e.g., `name.familyName`) for nested
    objects/dicts, case-insensitively. A path through a multi-valued
    attribute (`emails.value`) gives one value per element, and a
    multi-valued attribute of complex values without a sub-attribute
    (`emails`) stands for their `value` (RFC 7644 §3.4.2.2).
    """
    values = [item]
    multi_valued = False
    for part in attribute.split("."):
        found = []
        multi_valued = False
        for value in values:
            child = _get_one(value, part)
            if isinstance(child, list):
                multi_valued = True
                found.extend(child)
            elif child is not None:
                found.append(child)
        values = found
    if multi_valued:
        return [v if _is_simple(v) else _get_one(v, "value") for v in values]
    return values


def _is_simple(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool, datetime, date))


def _get_one(item: Any, name: str) -> Any:
    """Get a single attribute from a dict or object (case-insensitive)."""
    if item is None:
        return None
    if isinstance(item, dict):
        # Case-insensitive lookup
        if name in item:
            return item[name]
        lower = name.lower()
        for k, v in item.items():
            if k.lower() == lower:
                return v
        return None
    # `displayName.x`, or a class held in a field: no data of its own.
    if not dataclasses.is_dataclass(item) or isinstance(item, type):
        return None
    # Object: only its data fields, in snake_case (SCIM uses camelCase). A
    # filter on `password` would be an oracle, one on `to_dict` a crash.
    snake = _camel_to_snake(name)
    if snake in _filterable(item):
        return getattr(item, snake)
    return None


_NEVER_FILTERABLE = {"password"}


_FILTERABLE: dict[type, frozenset[str]] = {}


def _filterable(item: DataclassInstance) -> frozenset[str]:
    """A dataclass's fields a filter may read: once per class, not per item."""
    kind = type(item)
    if (names := _FILTERABLE.get(kind)) is None:
        names = frozenset(f.name for f in dataclasses.fields(item)) - _NEVER_FILTERABLE
        _FILTERABLE[kind] = names
    return names


@functools.lru_cache(maxsize=256)  # bounded: the names come from the client
def _camel_to_snake(name: str) -> str:
    """Convert camelCase to snake_case."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _eq(actual: Any, expected: Any, *, case_exact: bool) -> bool:
    """SCIM equality: case-insensitive for strings, but a few attributes'."""
    if isinstance(actual, str) and isinstance(expected, str) and not case_exact:
        return actual.lower() == expected.lower()
    return actual == expected


# =============================================================================
# Tokenizer
# =============================================================================


_TOKEN_RE = re.compile(
    r"""
    \s*
    (?:
        (?P<lparen>\() |
        (?P<rparen>\)) |
        (?P<string>"(?:[^"\\]|\\.)*") |
        (?P<number>-?\d+(?:\.\d+)?) |
        (?P<bool>(?:true|false)\b) |
        (?P<null>null\b) |
        (?P<word>[a-zA-Z_][a-zA-Z0-9_.]*)
    )
    """,
    re.VERBOSE,
)


@dataclass(frozen=True)
class Token:
    type: str
    value: str
    pos: int


def _tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        match = _TOKEN_RE.match(text, pos)
        if not match:
            msg = f"Unexpected character at position {pos}: {text[pos]!r}"
            raise SCIMFilterError(msg)
        for name, value in match.groupdict().items():
            if value is not None:
                tokens.append(Token(type=name, value=value, pos=pos))
                break
        pos = match.end()
    return tokens


# =============================================================================
# Parser
# =============================================================================


_KEYWORDS = {"and", "or", "not"}
_OPERATORS = {op.value for op in FilterOp}

# Hard cap on nested parenthesis depth. Each level costs ~5 stack frames
# (parse_or → parse_and → parse_not → parse_primary → parse_or), so Python's
# default recursion limit of 1000 is reached around ~200 levels. 100 is
# well below that and more than any legitimate SCIM filter needs.
_MAX_PAREN_DEPTH = 100

# Hard cap on and/or/not operators. A flat `a or b or c ...` chain needs no
# parentheses but still builds a left-deep tree, and evaluating it recurses
# once per operator: a few thousand operators raise RecursionError.
_MAX_LOGICAL_OPERATORS = 100


class _Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.pos = 0
        self._paren_depth = 0

    def peek(self) -> Token | None:
        if self.pos >= len(self.tokens):
            return None
        return self.tokens[self.pos]

    def consume(self) -> Token:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def parse(self) -> FilterExpression:
        expr = self._parse_or()
        remaining = self.peek()
        if remaining is not None:
            msg = f"Unexpected token at position {remaining.pos}"
            raise SCIMFilterError(msg)
        return expr

    def _parse_or(self) -> FilterExpression:
        left = self._parse_and()
        while self._peek_keyword("or"):
            self.consume()
            right = self._parse_and()
            left = Conjunction(op="or", left=left, right=right)
        return left

    def _parse_and(self) -> FilterExpression:
        left = self._parse_not()
        while self._peek_keyword("and"):
            self.consume()
            right = self._parse_not()
            left = Conjunction(op="and", left=left, right=right)
        return left

    def _parse_not(self) -> FilterExpression:
        if self._peek_keyword("not"):
            self.consume()
            return Negation(expr=self._parse_primary())
        return self._parse_primary()

    def _parse_primary(self) -> FilterExpression:
        token = self.peek()
        if token is None:
            msg = "Unexpected end of filter"
            raise SCIMFilterError(msg)

        if token.type == "lparen":
            if self._paren_depth >= _MAX_PAREN_DEPTH:
                msg = f"Filter exceeds maximum nesting depth of {_MAX_PAREN_DEPTH}"
                raise SCIMFilterError(msg)
            self.consume()
            self._paren_depth += 1
            try:
                expr = self._parse_or()
            finally:
                self._paren_depth -= 1
            close = self.peek()
            if close is None or close.type != "rparen":
                msg = "Missing closing parenthesis"
                raise SCIMFilterError(msg)
            self.consume()
            return expr

        if token.type == "word":
            return self._parse_simple()

        msg = f"Unexpected token {token.value!r} at position {token.pos}"
        raise SCIMFilterError(msg)

    def _parse_simple(self) -> SimpleExpression:
        attr_token = self.consume()
        op_token = self.peek()
        if op_token is None or op_token.type != "word":
            msg = f"Expected operator after {attr_token.value!r}"
            raise SCIMFilterError(msg)

        op_value = op_token.value.lower()
        if op_value not in _OPERATORS:
            msg = f"Unknown operator: {op_token.value!r}"
            raise SCIMFilterError(msg)
        self.consume()

        op = FilterOp(op_value)

        # `pr` has no value
        if op == FilterOp.PR:
            return SimpleExpression(attribute=attr_token.value, op=op, value=None)

        value_token = self.peek()
        if value_token is None:
            msg = f"Expected value after operator {op_value}"
            raise SCIMFilterError(msg)
        self.consume()
        value = self._parse_value(value_token)
        return SimpleExpression(attribute=attr_token.value, op=op, value=value)

    def _parse_value(self, token: Token) -> Any:
        if token.type == "string":
            # Strip quotes and unescape
            return token.value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        if token.type == "number":
            try:
                return float(token.value) if "." in token.value else int(token.value)
            except ValueError as e:  # thousands of digits
                msg = f"Invalid number at position {token.pos}"
                raise SCIMFilterError(msg) from e
        if token.type == "bool":
            return token.value == "true"
        if token.type == "null":
            return None
        # `word` could be a bareword that should have been a string
        msg = f"Invalid value at position {token.pos}: {token.value!r}"
        raise SCIMFilterError(msg)

    def _peek_keyword(self, keyword: str) -> bool:
        token = self.peek()
        return (
            token is not None
            and token.type == "word"
            and token.value.lower() == keyword
        )


def parse_filter(text: str) -> FilterExpression:
    """Parse a SCIM filter string into an expression tree.

    Raises:
        SCIMFilterError: If the filter is malformed.
    """
    if not text or not text.strip():
        msg = "Filter cannot be empty"
        raise SCIMFilterError(msg)

    tokens = _tokenize(text)
    if not tokens:
        msg = "Filter cannot be empty"
        raise SCIMFilterError(msg)

    operators = sum(
        1 for t in tokens if t.type == "word" and t.value.lower() in _KEYWORDS
    )
    if operators > _MAX_LOGICAL_OPERATORS:
        msg = (
            f"Filter has {operators} logical operators, "
            f"the maximum is {_MAX_LOGICAL_OPERATORS}"
        )
        raise SCIMFilterError(msg)

    parser = _Parser(tokens)
    return parser.parse()


__all__ = [
    "Conjunction",
    "FilterExpression",
    "FilterOp",
    "Negation",
    "SimpleExpression",
    "parse_filter",
]
