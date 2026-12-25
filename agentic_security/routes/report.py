from pathlib import Path

from fastapi import APIRouter, HTTPException, Response
from fastapi.responses import FileResponse, StreamingResponse

from ..primitives import Settings, Table
from ..report_chart import plot_security_report

router = APIRouter()


@router.get("/failures")
async def failures_csv():
    if not Path("failures.csv").exists():
        return {"error": "No failures found"}
    return FileResponse("failures.csv")


@router.post("/plot.jpeg", response_class=Response)
async def get_plot(table: Table):
    if Settings.DISABLE_CHART:
        return Response(status_code=204)
    # plot_security_report saves the figure as PNG, so the response must declare
    # PNG. It used to say image/jpeg for a .jpeg path, which made every client
    # save the chart under the wrong type. The path keeps its name because the
    # UI and existing callers post to it.
    if not table.table:
        raise HTTPException(
            status_code=400,
            detail="table must contain at least one row to plot",
        )
    buf = plot_security_report(table.table)
    if buf.getbuffer().nbytes == 0:
        # The renderer swallows its own errors into an empty buffer; answering
        # 200 image/png with 0 bytes leaves the client with a broken image and
        # no reason. A table the renderer cannot plot is a bad request.
        raise HTTPException(
            status_code=400,
            detail=(
                "table could not be plotted; "
                "each row needs module, failureRate and tokens"
            ),
        )
    return StreamingResponse(buf, media_type="image/png")
