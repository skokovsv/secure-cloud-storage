from botocore.exceptions import ClientError

from app.storage import S3_BUCKET, s3


def main() -> None:
    try:
        s3.head_bucket(Bucket=S3_BUCKET)
        print(f"Бакет {S3_BUCKET} уже существует")
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("404", "NoSuchBucket", "NotFound"):
            raise
        s3.create_bucket(Bucket=S3_BUCKET)
        print(f"Бакет {S3_BUCKET} создан")


if __name__ == "__main__":
    main()
