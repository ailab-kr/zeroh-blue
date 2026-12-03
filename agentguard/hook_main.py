"""훅 실행 입구. 작업 폴더(cwd)의 코드를 불러오지 않도록 파일 경로로 직접 실행한다."""
import sys

_here = __file__.replace("\\", "/").rsplit("/", 1)[0]
# sys.path[0]은 이 파일의 폴더(패키지 안)다. 패키지의 부모로 바꿔 모듈 이름이 표준 라이브러리를 가리지 않게 한다.
sys.path[0] = _here.rsplit("/", 1)[0]
sys.path[:] = [p for p in sys.path if p not in ("", ".")]

if __name__ == "__main__":
    from agentguard.hook import run
    sys.exit(run(sys.argv[1] if len(sys.argv) > 1 else ""))
