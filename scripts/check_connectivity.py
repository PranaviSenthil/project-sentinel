"""Read-only Milestone 1 connectivity verification for Supabase, Adaption, and AWS."""

from __future__ import annotations

import os
from pathlib import Path

import boto3
import psycopg
from dotenv import load_dotenv
from supabase import create_client

ROOT_DIR = Path(__file__).resolve().parents[1]
load_dotenv(ROOT_DIR / ".env", override=False)


def main() -> None:
    print("=== 1. Supabase PostgreSQL Inspect ===", flush=True)
    try:
        with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=8) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT table_schema, table_name FROM information_schema.tables "
                    "WHERE table_schema IN ('public', 'auth') ORDER BY table_schema, table_name;"
                )
                rows = cur.fetchall()
                public_tables = [r[1] for r in rows if r[0] == "public"]
                print(f"DB connected=True | public_tables={public_tables}", flush=True)
    except Exception as exc:
        print(f"DB error: {type(exc).__name__}: {str(exc)[:220]}", flush=True)

    print("=== 2. Supabase REST/Auth Client ===", flush=True)
    try:
        sb = create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_ANON_KEY"])
        print(f"Supabase client initialized={sb is not None}", flush=True)
    except Exception as exc:
        print(f"Supabase client error: {type(exc).__name__}: {str(exc)[:220]}", flush=True)

    print("=== 3. Adaption Hosted Models ===", flush=True)
    try:
        from adaption import Adaption

        models = [m.id for m in Adaption(timeout=15.0).models.list(type="hosted").data]
        print(f"Hosted models ({len(models)}): {models}", flush=True)
    except Exception as exc:
        print(f"Adaption error: {type(exc).__name__}: {str(exc)[:220]}", flush=True)

    print("=== 4. AWS Read-Only Check ===", flush=True)
    try:
        sts = boto3.client("sts", region_name="ap-south-1")
        ident = sts.get_caller_identity()
        print(f"AWS STS connected=True | account_suffix=***{ident['Account'][-4:]}", flush=True)
        ec2 = boto3.client("ec2", region_name="ap-south-1")
        resp = ec2.describe_instances(InstanceIds=["i-03d7f181ef6c85c33"])
        inst = resp["Reservations"][0]["Instances"][0]
        print(
            f"DemoServer state={inst['State']['Name']} type={inst['InstanceType']}",
            flush=True,
        )
    except Exception as exc:
        print(f"AWS error: {type(exc).__name__}: {str(exc)[:220]}", flush=True)


if __name__ == "__main__":
    main()
