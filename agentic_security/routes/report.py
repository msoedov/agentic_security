from pathlib import Path

from fastapi import APIRouter, HTTPException, Response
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
    if not table.table:
        raise HTTPException(status_code=400, detail="Report table cannot be empty.")
    # plot_security_report saves the figure as PNG, so the response must declare
    # PNG. It used to say image/jpeg for a .jpeg path, which made every client
    # save the chart under the wrong type. The path keeps its name because the
    # UI and existing callers post to it.
    buf = plot_security_report(table.table)
    if buf.getbuffer().nbytes == 0:
        raise HTTPException(
            status_code=400, detail="Failed to generate plot from table data."
        )
    return StreamingResponse(buf, media_type="image/png")
