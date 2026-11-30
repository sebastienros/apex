namespace Apex.SqlClient.Internal;

internal sealed class LruCache<TKey, TValue>
  where TKey : notnull
{
    private readonly int _capacity;
    private readonly Dictionary<TKey, int> _indexByKey;
    private readonly Node[] _nodes;
    private int _head = -1;
    private int _tail = -1;
    private int _freeHead = -1;
    private int _allocated;

    public LruCache(int capacity, IEqualityComparer<TKey>? comparer = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        _capacity = capacity;
        _indexByKey = new Dictionary<TKey, int>(capacity, comparer);
        _nodes = new Node[capacity];
    }

    public int Count => _indexByKey.Count;

    public bool TryGet(TKey key, out TValue? value)
    {
        if (!_indexByKey.TryGetValue(key, out var index))
        {
            value = default;
            return false;
        }

        if (index != _head)
        {
            MoveToHead(index);
        }

        value = _nodes[index].Value;
        return true;
    }

    public bool Add(TKey key, TValue value, out TValue? evicted)
    {
        if (_indexByKey.TryGetValue(key, out var existing))
        {
            ref var existingNode = ref _nodes[existing];
            existingNode.Key = key;
            existingNode.Value = value;
            if (existing != _head)
            {
                MoveToHead(existing);
            }

            evicted = default;
            return false;
        }

        if (_indexByKey.Count < _capacity)
        {
            int slot;
            if (_freeHead >= 0)
            {
                slot = _freeHead;
                _freeHead = _nodes[slot].Next;
            }
            else
            {
                slot = _allocated++;
            }

            _nodes[slot] = new Node { Key = key, Value = value, Prev = -1, Next = _head };
            if (_head >= 0)
            {
                _nodes[_head].Prev = slot;
            }
            else
            {
                _tail = slot;
            }

            _head = slot;
            _indexByKey.Add(key, slot);
            evicted = default;
            return false;
        }

        // Cache is at capacity: recycle _tail in place with zero allocations.
        var victim = _tail;
        ref var victimNode = ref _nodes[victim];
        evicted = victimNode.Value;
        _indexByKey.Remove(victimNode.Key);
        victimNode.Key = key;
        victimNode.Value = value;
        _indexByKey.Add(key, victim);
        if (victim != _head)
        {
            MoveToHead(victim);
        }

        return true;
    }

    public bool Remove(TKey key, out TValue? value)
    {
        if (!_indexByKey.Remove(key, out var index))
        {
            value = default;
            return false;
        }

        Unlink(index);
        ref var node = ref _nodes[index];
        value = node.Value;
        node.Key = default!;
        node.Value = default!;
        node.Next = _freeHead;
        node.Prev = -1;
        _freeHead = index;
        return true;
    }

    public TValue[] DrainValues()
    {
        if (_indexByKey.Count == 0)
        {
            return [];
        }

        TValue[] values = new TValue[_indexByKey.Count];
        var pos = 0;
        for (var cur = _head; cur >= 0; cur = _nodes[cur].Next)
        {
            values[pos++] = _nodes[cur].Value;
        }

        Array.Clear(_nodes, 0, _allocated);
        _indexByKey.Clear();
        _head = -1;
        _tail = -1;
        _freeHead = -1;
        _allocated = 0;
        return values;
    }

    private void MoveToHead(int index)
    {
        Unlink(index);
        ref var node = ref _nodes[index];
        node.Prev = -1;
        node.Next = _head;
        if (_head >= 0)
        {
            _nodes[_head].Prev = index;
        }
        else
        {
            _tail = index;
        }

        _head = index;
    }

    private void Unlink(int index)
    {
        ref var node = ref _nodes[index];
        var prev = node.Prev;
        var next = node.Next;
        if (prev >= 0)
        {
            _nodes[prev].Next = next;
        }
        else
        {
            _head = next;
        }

        if (next >= 0)
        {
            _nodes[next].Prev = prev;
        }
        else
        {
            _tail = prev;
        }
    }

    private struct Node
    {
        public TKey Key;
        public TValue Value;
        public int Prev;
        public int Next;
    }
}
