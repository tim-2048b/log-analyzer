"""treemap diagram maker.

This module take `pd.DataFrame` into a treemap diagram with plotly.express
"""
import argparse
from typing import Sequence

import pandas as pd
import plotly
import plotly.express as px

from util.const import Num_str_value

from util.load_csv import load_csv_df


def cmd_treemap(args: argparse.Namespace) -> int:

    df = load_csv_df(args.input)
    #hover_data_column = ["Task Category", "Date And Time"],
    # color , pathList,   continuous_mode[store value]

    treemap_df(
        df = df,
        pathlist = args.pathlist,
        title = "Tree map for sample data",
        color = args.color,

        continuous_mode = True,
        color_continuouse_scale = [
            [0, "red"],
            [0.5, "blue"],
            [1.0, "orange"]
        ]
    )

    return 0


"""
    Parameter:
        df: pandas.DataFrame as main data source
        pathlist: list[str] --- The sequence of path for tree with structure like
        title: str  Title of treemap
        hover_data_column: list[str] | str :  List or one entry with Column name  that should should up on hover
        color_discrete_map --- dict parameter with float[value between 0~1] -> color
"""
def treemap_df(
    df: pd.DataFrame,
    pathlist: list[str],
    title: str,
    color: str | pd.Series[int] | list[int],
    color_continuouse_scale: list [list[ Num_str_value ]] | None = None,
    hover_data_column: list[str] | str | None = None,
    continuous_mode: bool = False,
    color_discrete_sequence: list[str] | None = None,
    color_discrete_map: dict [float, str] | None = None,

    *args
):
    if (not continuous_mode is None) and (not color_discrete_map is None):
        print(f"Warning: continous_mode and color_discreate mode is exclusive; unset one")
    fig = px.treemap(
        df,
        path= pathlist,
        color=color,
        hover_data= hover_data_column,
        color_continuous_scale = color_continuouse_scale,
        color_discrete_sequence= px.colors.qualitative,
        range_color=[0, 2],
        title= title
    )

    fig.show()
    return 0




