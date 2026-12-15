FROM python:3.12-slim
WORKDIR /lab
COPY pyproject.toml LICENSE ./
COPY src src
COPY data data
RUN apt-get update && apt-get install -y --no-install-recommends libgl1 libglib2.0-0 && apt-get clean
RUN pip install --no-cache-dir . && useradd -m reviewer && mkdir samples && chown reviewer /lab
USER reviewer
ENV STREAMLIT_BROWSER_GATHER_USAGE_STATS=false
EXPOSE 8501
CMD ["streamlit","run","src/netsec_mcp/ui_demo.py","--server.address=0.0.0.0","--server.headless=true"]
