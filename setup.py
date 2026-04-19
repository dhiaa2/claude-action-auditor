from setuptools import setup, find_packages

with open("README.md", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="claude-action-auditor",
    version="1.0.0",
    description="Detect misconfigured Anthropic claude-code-action deployments in GitHub repos",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="dhiaa2",
    url="https://github.com/dhiaa2/claude-action-auditor",
    license="MIT",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "requests>=2.28.0",
        "PyYAML>=6.0",
    ],
    entry_points={
        "console_scripts": [
            "claude-action-auditor=claude_action_auditor.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
    ],
    keywords="security github-actions claude anthropic misconfiguration scanner",
)
