"""Licence identification from texts that hold several licences.

The trigger was SciPy: its METADATA ``License`` field carries its own BSD-3-Clause text and the
licences of what its wheel bundles, GPL-3.0 with the GCC Runtime Library Exception among them
(``libgfortran``). GPL-3.0's section 13 names the Affero licence, so a signature that only asked
for "gnu affero general public license" and "version 3" called it AGPL-3.0, which a policy
denies. The texts below are the licences' own title lines and well-known sentences, not copies.
"""

import pytest

from superscrubber104.licences import identify_text

BSD3 = (
    "Copyright (c) 2001 Example Developers. All rights reserved. "
    "Redistribution and use in source and binary forms, with or without modification, are "
    "permitted provided that the following conditions are met: ... Neither the name of the "
    "copyright holder nor the names of its contributors may be used to endorse ..."
)
GPL3 = (
    "GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n ... "
    "13. Use with the GNU Affero General Public License. Notwithstanding any other provision "
    "of this License, you have permission to link or combine any covered work with a work "
    "licensed under version 3 of the GNU Affero General Public License ..."
)
GCC_EXCEPTION = "GCC RUNTIME LIBRARY EXCEPTION Version 3.1, 31 March 2009 ..."
AGPL3 = (
    "GNU AFFERO GENERAL PUBLIC LICENSE\n                       Version 3, 19 November 2007\n ..."
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # SciPy's case: its own BSD-3-Clause and a bundled GPL-3.0 with the GCC exception
        (BSD3 + "\n\n" + GPL3 + "\n\n" + GCC_EXCEPTION,
         "BSD-3-Clause AND (GPL-3.0-or-later WITH GCC-exception-3.1)"),
        (GPL3, "GPL-3.0-only"),  # its mention of the Affero licence is not AGPL
        (AGPL3, "AGPL-3.0-only"),
        ("Licensed under the GNU Affero General Public License version 3.", "AGPL-3.0-only"),
        (BSD3, "BSD-3-Clause"),  # not also BSD-2-Clause, which it covers
        ("Nothing a licence would say.", None),
    ],
)  # fmt: skip
def test_every_licence_in_a_text_is_reported(text: str, expected: str | None) -> None:
    result = identify_text(text)
    if expected is None or " AND " not in expected:
        assert result == expected
    else:  # the order of an AND does not matter
        assert result is not None and set(result.split(" AND ")) == set(expected.split(" AND "))
