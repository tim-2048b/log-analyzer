"""treemap diagram maker.

This module take `pd.DataFrame` into a treemap diagram with plotly.express
"""
from __future__ import annotations

import argparse
import logging

import pandas as pd
import plotly.express as px

from util.const import NumStrValue
from util.load_csv import load_csv_df

log = logging.getLogger("app")


def cmd_treemap(args: argparse.Namespace) -> int:

    df = load_csv_df(args.input)
    # hover_data_column = ["Task Category", "Date And Time"],
    # color , pathList,   continuous_mode[store value]

    treemap_df(
        df=df,
        path_list=args.pathlist,
        title="Tree map for sample data",
        color=args.color,

        continuous_mode=True,
        color_continuous_scale=[
            [0, "red"],
            [0.5, "blue"],
            [1.0, "orange"]
        ]
    )

    return 0


def treemap_df(
    df: pd.DataFrame,
    path_list: list[str],
    color: str | pd.Series[int] | list[int],
    title: str = "Default title for treemap",
    color_continuous_scale: list[list[NumStrValue]] | None = None,
    hover_data_column: list[str] | str | None = None,
    continuous_mode: bool = False,

    color_discrete_map: dict[float, str] | None = None,

    *args
):
    """
    Parameter:
        df: pandas.DataFrame as main data source
        path_list: list[str] --- The sequence of path for tree with structure like
        title: str  Title of treemap
        hover_data_column: list[str] | str :  List or one entry with Column name  that should should up on hover
        color_discrete_sequence   discrete color sequence for coloring. for example `builtin` plotly.express.colors.qualitative,
            default is none
        color_discrete_map --- dict parameter with float[value between 0~1] -> color
    """
    if (continuous_mode is not None) and (color_discrete_map is not None):
        print(f"Warning: continous_mode and color_discreate mode is exclusive; unset one")

    print(f"Plotting {df.shape[0]} row with {df.shape[1]} columns")

    fig = px.treemap(
        df,
        path=path_list,
        color=color,
        hover_data=hover_data_column,
        color_continuous_scale=color_continuous_scale,
        color_discrete_sequence=None,
        range_color=[0, 2],
        title=title
    )

    fig.show()
    return 0
