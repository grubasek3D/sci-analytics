"""Synthetic episodes of care for the demo and the tests.

Every value is made up. The number of episodes in each site and age group is fixed below; the
order of the rows and the length of stay come from a random generator with a fixed seed, so a run
gives the same rows each time. The rows name no person, place or date, and nothing is read from or
written to a file.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from numpy.typing import NDArray

SEED = 2026
ID_COLUMN = "episode_id"
SITE_COLUMN = "site"
AGE_COLUMN = "age_group"
STAY_COLUMN = "length_of_stay"
SITES = ("A", "B", "C")
AGE_GROUPS = ("0-17", "18-44", "45-64", "65-79", "80+")
# Episodes per site, one number per age group in the order of `AGE_GROUPS`. Two cells are below
# the masking floor of 10 and each is the only small cell in its site and in its age group, so a
# table by site and age group shows both primary and secondary masking.
CELL_SIZES: dict[str, tuple[int, ...]] = {
    "A": (180, 620, 710, 540, 260),
    "B": (95, 410, 480, 350, 7),
    "C": (3, 150, 220, 160, 45),
}
# Mean length of stay in days, one number per age group.
MEAN_STAY_DAYS = (2.0, 3.0, 4.5, 6.0, 8.0)


def episodes(seed: int = SEED) -> pd.DataFrame:
    """One row per episode: `episode_id`, `site`, `age_group` and `length_of_stay` in whole days
    (at least 1), in random order."""
    rng = np.random.default_rng(seed)
    sites: list[str] = []
    ages: list[str] = []
    stays: list[NDArray[np.int64]] = []
    for site, sizes in CELL_SIZES.items():
        for age, size, mean in zip(AGE_GROUPS, sizes, MEAN_STAY_DAYS, strict=True):
            sites.extend([site] * size)
            ages.extend([age] * size)
            stays.append(rng.poisson(mean - 1.0, size) + 1)
    rows = pd.DataFrame({SITE_COLUMN: sites, AGE_COLUMN: ages, STAY_COLUMN: np.concatenate(stays)})
    rows = rows.iloc[rng.permutation(len(rows))].reset_index(drop=True)
    rows.insert(0, ID_COLUMN, [f"E{number:05d}" for number in range(1, len(rows) + 1)])
    return rows
