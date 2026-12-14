"""Fixed local Whisper worker. JSON specification, no shell, no automatic downloads."""
import hashlib
import importlib.metadata as meta
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import threading
import time


def digest(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    return h.hexdigest()


def qa(result, duration):
    errors = []
    previous = 0.0
    for i, s in enumerate(result.get('segments', [])):
        a, b = float(s['start']), float(s['end'])
        if not (math.isfinite(a) and math.isfinite(b) and 0 <= a <= b <= duration + 1.0):
            errors.append(f'segment {i}: invalid time bounds')
        if a < previous:
            errors.append(f'segment {i}: nonmonotonic start')
        previous = a
        for w in s.get('words', []):
            x, y = float(w['start']), float(w['end'])
            if not (math.isfinite(x) and math.isfinite(y) and 0 <= x <= y <= duration + 1.0):
                errors.append(f'segment {i}: invalid word timing')
    return errors


def checked_file(p):
    p = Path(p)
    # Parent/root components were checked by Node; recheck leaf before use.
    if p.is_symlink() or not p.is_file() or p.stat().st_nlink != 1:
        raise ValueError('Expected regular file without links: ' + str(p))
    return p


MEDIA_FORMATS = 'wav,mp3,flac,ogg,mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,aac,asf'

class StopRequested(Exception):
    pass

_cancel = threading.Event()

def check_cancel():
    if _cancel.is_set():
        raise StopRequested('Stop requested; partial outputs retained')

def command(argv, timeout=120):
    # Own the exact Popen process handle, never resolve or kill by PID.
    check_cancel()
    child = subprocess.Popen(argv, shell=False, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + timeout
    while True:
        if _cancel.is_set() or time.monotonic() >= deadline:
            cancelled = _cancel.is_set()
            try:
                child.terminate()
                child.communicate(timeout=5)
            except Exception as error:
                raise RuntimeError('Child termination uncertain; recovery required') from error
            if cancelled:
                raise StopRequested('Stop requested; direct media process exited; descendants not verified')
            raise subprocess.TimeoutExpired(argv, timeout)
        try:
            out, err = child.communicate(timeout=min(.2, max(.001, deadline-time.monotonic())))
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, argv, output=out, stderr=err)
            check_cancel()
            return out
        except subprocess.TimeoutExpired:
            pass

def listen_for_stop(stream):
    # This is private parent/child stdin, not a public MCP command channel.
    try:
        for line in stream:
            if line.strip() == 'cancel':
                _cancel.set()
                return
        _cancel.set()  # parent closed the control pipe
    except Exception:
        _cancel.set()


def main(spec):
    check_cancel()
    import torch
    import whisper
    versions = {'python': sys.version, 'interpreter': sys.executable,
                'openai-whisper': meta.version('openai-whisper'), 'torch': meta.version('torch')}
    if versions['openai-whisper'] != '20250625':
        raise ValueError('Engine version differs from reviewed 20250625; compatibility review required')
    if spec['action'] == 'preflight':
        models = {}
        for name in ('large-v3-turbo', 'large-v3', 'medium'):
            p = Path(spec['models']) / (name + '.pt')
            expected = whisper._MODELS[name].split('/')[-2]
            models[name] = {'exists': p.is_file(), 'expectedSha256': expected, 'verified': False}
            if p.is_file():
                checked_file(p)
                actual = digest(p)
                models[name].update(bytes=p.stat().st_size, sha256=actual, verified=actual == expected)
        return {'versions': versions, 'models': models, 'cudaAvailable': torch.cuda.is_available(),
                'ffmpeg': command([spec['ffmpeg'], '-version']).decode(errors='replace').splitlines()[0],
                'ffprobe': command([spec['ffprobe'], '-version']).decode(errors='replace').splitlines()[0],
                'freeBytes': __import__('shutil').disk_usage(spec['output']).free,
                'inferencePerformed': False, 'hostMemory': spec['hostMemory']}
    p = spec['parameters']
    model_path = checked_file(Path(spec['models']) / (p['model'] + '.pt'))
    expected = whisper._MODELS[p['model']].split('/')[-2]
    actual = digest(model_path)
    if actual != expected:
        raise ValueError('Model SHA-256 does not match installed official Whisper registry')
    if p['task'] == 'translate' and p['model'] == 'large-v3-turbo':
        raise ValueError('Turbo is not approved for speech-to-English translation')
    if p['language'] is not None and p['language'] not in whisper.tokenizer.LANGUAGES:
        raise ValueError('Unsupported language code')
    if p['device'] == 'cuda' and not torch.cuda.is_available():
        raise ValueError('CUDA requested but unavailable; no silent CPU fallback')
    torch.set_num_threads(p['threads'])
    model = None  # Load only if at least one item needs inference.
    reports = []
    import importlib.util
    batch_spec = importlib.util.spec_from_file_location('whisper_batch', Path(__file__).with_name('whisper_batch.py'))
    batch = importlib.util.module_from_spec(batch_spec)
    batch_spec.loader.exec_module(batch)
    previous = batch.index(spec.get('resumeRunId'), spec['output'])
    import numpy as np
    from whisper.utils import get_writer
    os.environ['PATH'] = str(Path(spec['ffmpeg']).parent) + os.pathsep + os.environ.get('PATH', '')
    for i, item in enumerate(spec['inputs']):
        check_cancel()
        src = checked_file(item['absolute'])
        if digest(src) != item['sha256']:
            raise ValueError('Input changed before inference')
        out = Path(spec['output']) / ('audio-' + str(i + 1).zfill(3))
        reuse_key = batch.key(item, p, versions, actual)
        if reuse_key in previous:
            def verify_input_after_reuse():
                if src.stat().st_size != item['bytes'] or digest(src) != item['sha256']:
                    raise ValueError('Input changed during reuse; partial copy retained')
            reports.append({'item': i + 1, **batch.reuse(previous[reuse_key], out, verify_input_after_reuse)})
            continue
        out.mkdir(exist_ok=False)
        metadata = json.loads(command([spec['ffprobe'], '-v', 'error', '-protocol_whitelist', 'file,pipe', '-format_whitelist', MEDIA_FORMATS, '-show_streams',
                                       '-show_format', '-of', 'json', str(src)]))
        (out / 'probe.json').write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding='utf-8')
        streams = [s for s in metadata['streams'] if s.get('codec_type') == 'audio']
        index = p['audioStream']
        if index >= len(streams):
            raise ValueError('Audio stream does not exist')
        channels = int(streams[index].get('channels', 0))
        if p['channel'] is None and channels > 1 and not p['mixChannels']:
            raise ValueError('Multichannel source: choose channel or explicitly approve mixChannels')
        if p['channel'] is not None and p['channel'] >= channels:
            raise ValueError('Channel does not exist')
        # Decode once to local PCM. Never overwrite any source or prior derivative.
        pcm = out / 'working.pcm'
        argv = [spec['ffmpeg'], '-nostdin', '-v', 'error', '-n', '-protocol_whitelist', 'file,pipe', '-format_whitelist', MEDIA_FORMATS, '-i', str(src), '-map', f'0:a:{index}']
        if p['channel'] is not None:
            argv += ['-af', 'pan=mono|c0=c' + str(p['channel'])]
        argv += ['-t', '36001', '-ac', '1', '-ar', '16000', '-f', 's16le', str(pcm)]
        command(argv, timeout=spec['maxDecodeSeconds'])
        if pcm.stat().st_size > _152_000_000:
            raise ValueError('Decoded audio exceeds 200 minutes; use a bounded source')
        audio = np.fromfile(pcm, dtype='<i2').astype(np.float32) / 32768.0
        duration = len(audio) / 16000.0
        if not math.isfinite(duration) or duration <= 0 or duration > 36000:
            raise ValueError('Invalid or excessive duration')
        clips = p['clips']
        if clips:
            if any(t > duration for t in clips):
                raise ValueError('Clip outside source duration')
            if any(clips[j] >= clips[j + 1] for j in range(len(clips) - 1)):
                raise ValueError('Clip boundaries must be strictly increasing')
        options = dict(language=p['language'], task=p['task'], fp16=p['device'] == 'cuda',
                       verbose=None, temperature=tuple(p['temperatures']),
                       condition_on_previous_text=p['conditionOnPreviousText'], initial_prompt=p['initialPrompt'],
                       carry_initial_prompt=p['carryInitialPrompt'], beam_size=p['beamSize'], best_of=p['bestOf'],
                       patience=p['patience'], length_penalty=p['lengthPenalty'], suppress_tokens=p['suppressTokens'],
                       compression_ratio_threshold=p['compressionRatioThreshold'], logprob_threshold=p['logprobThreshold'],
                       no_speech_threshold=p['noSpeechThreshold'], word_timestamps=p['wordTimestamps'],
                       prepend_punctuations=p['prependPunctuations'], append_punctuations=p['appendPunctuations'],
                       clip_timestamps=clips if clips else '0', hallucination_silence_threshold=p['hallucinationSilenceThreshold'])
        if model is None:
            model = whisper.load_model(str(model_path), device=p['device'])
        check_cancel()
        result = model.transcribe(audio, **options)
        check_cancel()  # inference may not be interruptible; never claim an immediate stop
        with (out / 'result.raw.json').open('x', encoding='utf-8') as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        errors = qa(result, duration)
        if digest(src) != item['sha256']:
            errors.append('Source changed during inference')
        writer_options = {'highlight_words': p['highlightWords'], 'max_line_width': p['maxLineWidth'],
                          'max_line_count': p['maxLineCount'], 'max_words_per_line': p['maxWordsPerLine']}
        if not errors:
            get_writer(p['outputFormat'], str(out))(result, 'transcript.wav', options=writer_options)
            formats = ['txt', 'srt', 'vtt', 'tsv', 'json'] if p['outputFormat'] == 'all' else [p['outputFormat']]
            for extension in formats:
                f = checked_file(out / ('transcript.' + extension))
                f.read_text(encoding='utf-8')  # Empty TXT may be legitimate silence.
        report = {'input': item['relative'], 'sourceSha256': item['sha256'], 'duration': duration,
                  'versions': versions, 'modelSha256': actual, 'effectiveParameters': p,
                  'detectedLanguage': result.get('language'), 'technicalQA': errors or 'PASS: bounds, source integrity',
                  'humanListening': False, 'contentQA': 'Not performed; ASR requires review',
                  'languageDetectionScope': 'Initial detection is not proof of whole-recording language',
                  'timeBasis': 'Whisper original source time; offsets not added again',
                  'outputs': [{'name': f.name, 'bytes': f.stat().st_size, 'sha256': digest(f)}
                              for f in out.iterdir() if f.is_file()]}
        with (out / 'report.json').open('x', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        reports.append({'item': i + 1, 'technicalQA': report['technicalQA'], 'report': str(out / 'report.json')})
        if errors:
            raise ValueError('Technical QA failed; raw outputs retained')
        check_cancel()
        batch.complete(out, reuse_key)
    return {'items': reports, 'humanListening': False, 'completed': True}


if __name__ == '__main__':
    try:
        sys.stdin.reconfigure(encoding='utf-8')
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
        spec = json.loads(sys.stdin.readline())
        # Load native dependencies before starting the blocking control-reader thread.
        # Stop requests sent during imports remain queued; imports cannot be cancelled.
        import torch
        import whisper
        if spec.get('_control') == 'stdin-v1':
            threading.Thread(target=listen_for_stop, args=(sys.stdin,), daemon=True).start()
        import contextlib
        with contextlib.redirect_stdout(sys.stderr):
            result = main(spec)
        print(json.dumps(result, ensure_ascii=False))
    except Exception as e:
        print(json.dumps({'failed': True, 'error': str(e)}, ensure_ascii=False))
        sys.exit(1)
