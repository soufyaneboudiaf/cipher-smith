from setuptools import setup, find_packages

setup(
    name="ciphersmith",
    version="1.0.0",
    description="CipherSmith — cryptography challenge solver toolkit",
    packages=find_packages(),
    entry_points={
        "console_scripts": [
            "ciphersmith=crypto_tool.cli:main",
        ],
    },
    python_requires=">=3.8",
)
