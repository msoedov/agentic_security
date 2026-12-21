from pathlib import Path

from fastapi import APIRouter, Response
from fastapi.responses import FileResponse, StreamingResponse

from ..primitives import Table
from ..report_chart import plot_security_report

router = APIRouter()


@router.get("/failures")
async def failures_csv():
    if not Path("failures.csv").exists():
        return {"error": "No failures found"}
    return FileResponse("failures.csv")


@router.post("/plot.jpeg", response_class=Response)
async def get_plot(table: Table):
    # plot_security_report saves the figure as PNG, so the response must declare
    # PNG. It used to say image/jpeg for a .jpeg path, which made every client
    # save the chart under the wrong type. The path keeps its name because the
    # UI and existing callers post to it.
    buf = plot_security_report(table.table)
    return StreamingResponse(buf, media_type="image/png")
