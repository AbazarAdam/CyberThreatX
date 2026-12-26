import pytest

from sigma_condition import SigmaConditionError, compile_condition


def check(condition, **results):
    return compile_condition(condition, results)(results)


@pytest.mark.parametrize('condition, results, expected', [
    ('a', {'a': True}, True),
    ('a and b', {'a': True, 'b': False}, False),
    ('a or b', {'a': False, 'b': True}, True),
    # "not" applies to the next term only
    ('not a and b', {'a': False, 'b': False}, False),
    ('not a and b', {'a': False, 'b': True}, True),
    # "and" binds tighter than "or"
    ('a or b and c', {'a': True, 'b': False, 'c': False}, True),
    ('(a or b) and c', {'a': True, 'b': False, 'c': False}, False),
    ('a and not (b or c)', {'a': True, 'b': False, 'c': True}, False),
    ('a and not (b or c)', {'a': True, 'b': False, 'c': False}, True),
])
def test_boolean_logic(condition, results, expected):
    assert check(condition, **results) is expected


@pytest.mark.parametrize('condition, results, expected', [
    ('all of sel*', {'sel1': True, 'sel2': True}, True),
    ('all of sel*', {'sel1': True, 'sel2': False}, False),
    ('1 of sel*', {'sel1': False, 'sel2': True}, True),
    ('any of sel*', {'sel1': False, 'sel2': False}, False),
    ('2 of sel*', {'sel1': True, 'sel2': False}, False),
    ('all of them', {'a': True, 'b': True, '_ignored': False}, True),
    # The two mixed forms the old evaluator could never match
    ('img and all of cmd*', {'img': True, 'cmd1': True, 'cmd2': True}, True),
    ('img and all of flag* and target', {'img': True, 'flag1': True, 'target': True}, True),
    ('img and all of cmd*', {'img': False, 'cmd1': True, 'cmd2': True}, False),
    ('sel and not 1 of filter_*', {'sel': True, 'filter_a': False, 'filter_b': True}, False),
])
def test_quantifiers(condition, results, expected):
    assert check(condition, **results) is expected


def test_names_are_case_insensitive():
    assert check('Selection AND NOT Filter', selection=True, filter=False) is True


def test_list_of_conditions_matches_if_any_does():
    assert check(['a', 'b'], a=False, b=True) is True


@pytest.mark.parametrize('condition', [
    '', 'a and', 'a b', '(a', 'a)', 'missing', '1 of missing*', 'a | count() > 5', [],
])
def test_bad_conditions_are_rejected(condition):
    with pytest.raises(SigmaConditionError):
        compile_condition(condition, ['a', 'b'])
