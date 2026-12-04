/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov (used some GPL code)
 */

#ifndef MMAP_UTILS_H_
#define MMAP_UTILS_H_

struct new_packet_header {
  int flag_ready;
  int size;
};

struct packet_ring_buffer {
  char **pg_vec;
  unsigned int head;
  unsigned int frames_per_block;
  unsigned int frame_size;
  unsigned int frame_max;

  unsigned int pg_vec_order;
  unsigned int pg_vec_pages;
  unsigned int pg_vec_len;

  atomic_t pending;
};

struct packet_ring_buffer tx_ring;

struct pkt_mmap {
  struct tpacket_req *req;
  int order;
  struct packet_ring_buffer *rb;
  char **pg_vec;
  /* character device structures */
  dev_t mmap_dev;
  struct cdev *mmap_cdev;
  int max_packets;
  int number_packets;
  u64 sequence;
  u64 dropped;
  atomic_t reader_open;
  struct mutex mapping_lock;
  unsigned int mappings;
  char capture_buffer[ADS_CAPTURE_BYTES];
  spinlock_t writer_lock;
  const struct vm_operations_struct *packet_mmap_ops;
};

static struct pkt_mmap *mmap_rx;

static int packet_mmap(struct vm_area_struct *vma, struct pkt_mmap *p_mmap);
static void packet_mm_open_tx(struct vm_area_struct *vma) {}
static void packet_mm_close_tx(struct vm_area_struct *vma) {}

static const struct vm_operations_struct packet_mmap_ops_tx = {
    .open = packet_mm_open_tx,
    .close = packet_mm_close_tx,
};

// RX
static void recover_reader_slots(struct pkt_mmap *ring);

static void packet_mm_open_rx(struct vm_area_struct *vma)
{
  struct pkt_mmap *ring = vma->vm_file->private_data;

  mutex_lock(&ring->mapping_lock);
  ++ring->mappings;
  mutex_unlock(&ring->mapping_lock);
}

static void packet_mm_close_rx(struct vm_area_struct *vma)
{
  struct pkt_mmap *ring = vma->vm_file->private_data;

  mutex_lock(&ring->mapping_lock);
  if (--ring->mappings == 0)
    recover_reader_slots(ring);
  mutex_unlock(&ring->mapping_lock);
}

static const struct vm_operations_struct packet_mmap_ops_rx = {
    .open = packet_mm_open_rx,
    .close = packet_mm_close_rx,
};

/* methods of the character device */
static int mmap_open_rx(struct inode *inode, struct file *filp);
static int mmap_release_rx(struct inode *inode, struct file *filp);
static int mmap_mmap_rx(struct file *filp, struct vm_area_struct *vma);
static ssize_t mmap_read_rx(struct file *filp, char __user *buffer, size_t count, loff_t *offset);

/* the file operations, i.e. all character device methods */
static struct file_operations mmap_fops_rx = {
    .open = mmap_open_rx,
    .release = mmap_release_rx,
    .mmap = mmap_mmap_rx,
    .read = mmap_read_rx,
    .owner = THIS_MODULE,
};

/* character device open method */
static int mmap_open_rx(struct inode *inode, struct file *filp)
{
  struct pkt_mmap *ring;
  int ret = -ENODEV;

  if (!capable(CAP_NET_ADMIN))
    return -EPERM;
  mutex_lock(&sniffer_config_lock);
  ring = mmap_rx;
  if (isSniffer && ring) {
    ret = -EBUSY;
    if (atomic_cmpxchg(&ring->reader_open, 0, 1) == 0) {
      filp->private_data = ring;
      ret = 0;
    }
  }
  mutex_unlock(&sniffer_config_lock);
  return ret;
}
/* character device last close method */
static int mmap_release_rx(struct inode *inode, struct file *filp)
{
  struct pkt_mmap *ring = filp->private_data;

  recover_reader_slots(ring);
  atomic_set(&ring->reader_open, 0);
  return 0;
}

static ssize_t mmap_read_rx(struct file *filp, char __user *buffer, size_t count, loff_t *offset)
{
  const struct pkt_mmap *ring = filp->private_data;
  const struct AdsRingInfo info = { ADS_RING_VERSION, ring->req->tp_block_nr * PAGE_SIZE };

  return simple_read_from_buffer(buffer, count, offset, &info, sizeof(info));
}

/* character device mmap method */
static int mmap_mmap_rx(struct file *filp, struct vm_area_struct *vma)
{
  struct pkt_mmap *ring = filp->private_data;
  int ret = -EBUSY;

  if (!(vma->vm_flags & VM_SHARED) || !(vma->vm_flags & VM_WRITE))
    return -EINVAL;
  mutex_lock(&ring->mapping_lock);
  if (!ring->mappings) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    vm_flags_set(vma, VM_DONTCOPY | VM_DONTDUMP | VM_DONTEXPAND);
#else
    vma->vm_flags |= VM_DONTCOPY | VM_DONTDUMP | VM_DONTEXPAND;
#endif
    ret = packet_mmap(vma, ring);
    if (!ret)
      ++ring->mappings;
  }
  mutex_unlock(&ring->mapping_lock);
  return ret;
}

static int packet_mmap(struct vm_area_struct *vma, struct pkt_mmap *p_mmap) {
  unsigned long size, expected_size;
  unsigned long start;
  int err = -EINVAL;
  int i;

  if (vma->vm_pgoff)
    return -EINVAL;

  expected_size = 0;

  if (p_mmap->rb->pg_vec) {
    expected_size +=
        p_mmap->rb->pg_vec_len * p_mmap->rb->pg_vec_pages * PAGE_SIZE;
  }

  if (expected_size == 0)
    goto out;

  size = vma->vm_end - vma->vm_start;
  if (size != expected_size)
    goto out;

  start = vma->vm_start;
  if (p_mmap->rb->pg_vec == NULL)
    return 0;

  for (i = 0; i < p_mmap->rb->pg_vec_len; i++) {
    struct page *page = virt_to_page(p_mmap->rb->pg_vec[i]);
    int pg_num;

    for (pg_num = 0; pg_num < p_mmap->rb->pg_vec_pages; pg_num++, page++) {
      err = vm_insert_page(vma, start, page);
      if (unlikely(err))
        goto out;
      start += PAGE_SIZE;
    }
  }

  vma->vm_ops = p_mmap->packet_mmap_ops;
  err = 0;

out:
  return err;
}

static inline char *alloc_one_pg_vec_page(unsigned long order) {
  gfp_t gfp_flags = GFP_KERNEL | __GFP_COMP | __GFP_ZERO | __GFP_NOWARN;

  return (char *)__get_free_pages(gfp_flags, order);
}

static void free_pg_vec(char **pg_vec, unsigned int order, unsigned int len) {
  int i;

  for (i = 0; i < len; i++) {
    if (likely(pg_vec[i]))
      free_pages((unsigned long)pg_vec[i], order);
  }
  kvfree(pg_vec);
}

static char **alloc_pg_vec(struct tpacket_req *req, int order) {
  unsigned int block_nr = req->tp_block_nr;
  char **pg_vec;
  int i;

  pg_vec = kvcalloc(block_nr, sizeof(*pg_vec), GFP_KERNEL);
  if (unlikely(!pg_vec))
    goto out;

  for (i = 0; i < block_nr; i++) {
    pg_vec[i] = alloc_one_pg_vec_page(order);
    if (unlikely(!pg_vec[i]))
      goto out_free_pgvec;
    memset(pg_vec[i], 0, req->tp_block_size);
  }

out:
  return pg_vec;

out_free_pgvec:
  free_pg_vec(pg_vec, order, block_nr);
  pg_vec = NULL;
  goto out;
}

inline void *packet_lookup_frame(unsigned int position,
                                 struct pkt_mmap *p_mmap) {
  unsigned int pg_vec_pos, frame_offset;
  void *hraw;

  pg_vec_pos = position / p_mmap->rb->frames_per_block;
  frame_offset = position % p_mmap->rb->frames_per_block;

  hraw =
      p_mmap->rb->pg_vec[pg_vec_pos] + (frame_offset * p_mmap->rb->frame_size);

  return hraw;
}

static void recover_reader_slots(struct pkt_mmap *ring)
{
  int position;

  /* The last file reference includes all mappings. No reader can still be
   * accessing a slot when release runs, and the producer holds writer_lock. */
  spin_lock_bh(&ring->writer_lock);
  for (position = 1; position < ring->max_packets; ++position) {
    struct new_packet_header *frame = packet_lookup_frame(position, ring);

    if (READ_ONCE(frame->flag_ready) == 2)
      WRITE_ONCE(frame->flag_ready, 0);
  }
  spin_unlock_bh(&ring->writer_lock);
}

static void publish_counter(struct AdsRingControl *control, struct AdsRingCounter *counter, u64 value)
{
  const u32 publication = READ_ONCE(control->publication);

  WRITE_ONCE(control->publication, publication + 1);
  smp_wmb();
  WRITE_ONCE(counter->low, lower_32_bits(value));
  WRITE_ONCE(counter->high, upper_32_bits(value));
  smp_store_release(&control->publication, publication + 2);
}

static void report_capture_loss(struct pkt_mmap *ring)
{
  struct AdsRingControl *control = (struct AdsRingControl *)ring->rb->pg_vec[0];

  spin_lock_bh(&ring->writer_lock);
  publish_counter(control, &control->dropped, ++ring->dropped);
  spin_unlock_bh(&ring->writer_lock);
}

/* Frame zero publishes the last committed sequence. State 2 reserves a frame
 * until the current writer or reader has finished accessing the payload.
 */
static bool mmap_capture_packet(struct pkt_mmap *ring, struct sk_buff *skb,
                                int offset, int length, unsigned int direction)
{
  const int capture_length = min(length, ADS_CAPTURE_BYTES);
  struct AdsRingControl *control = (struct AdsRingControl *)ring->rb->pg_vec[0];
  struct new_packet_header *frame;
  int next, previous;
  bool captured = false;

  spin_lock_bh(&ring->writer_lock);
  next = ring->number_packets + 1;
  if (next >= ring->max_packets)
    next = 1;

  frame = packet_lookup_frame(next, ring);
  previous = READ_ONCE(frame->flag_ready);
  if ((previous == 0 || previous == 1) &&
      skb_copy_bits(skb, offset, ring->capture_buffer, capture_length) == 0) {
    /* A copy failure must leave the previously published frame intact. */
    previous = READ_ONCE(frame->flag_ready);
    if ((previous == 0 || previous == 1) &&
        cmpxchg(&frame->flag_ready, previous, 2) == previous) {
      const struct AdsCaptureInfo info = { length, direction, ktime_get_ns(), ring->dropped };

      BUILD_BUG_ON(sizeof(*frame) + ADS_CAPTURE_BYTES > ADS_FRAME_SEQUENCE_OFFSET);
      memcpy(frame + 1, ring->capture_buffer, capture_length);
      ring->sequence++;
      memcpy((char *)frame + ADS_FRAME_SEQUENCE_OFFSET, &ring->sequence, sizeof(ring->sequence));
      memcpy((char *)frame + ADS_FRAME_BYTES - sizeof(info), &info, sizeof(info));
      frame->size = capture_length;
      smp_store_release(&frame->flag_ready, 1);
      ring->number_packets = next;
      WRITE_ONCE(control->head, next);
      publish_counter(control, &control->sequence, ring->sequence);
      captured = true;
    }
  }
  if (!captured)
    publish_counter(control, &control->dropped, ++ring->dropped);
  spin_unlock_bh(&ring->writer_lock);
  return captured;
}

/* init mmap */
static int init_mmap_all(long buf_size, struct pkt_mmap *p_mmap,
                         const struct vm_operations_struct *packet_mmap_ops) {
  int block_count;
  int ret;

  BUILD_BUG_ON(PAGE_SIZE < 2 * ADS_FRAME_BYTES || PAGE_SIZE % ADS_FRAME_BYTES != 0);
  if (buf_size < 2 * ADS_FRAME_BYTES || buf_size > ADS_MAX_RING_BYTES)
    return -EINVAL;

  block_count = max_t(int, 1, buf_size / PAGE_SIZE);
  p_mmap->packet_mmap_ops = packet_mmap_ops;

  p_mmap->req = kzalloc(sizeof(*p_mmap->req), GFP_KERNEL);
  if (!p_mmap->req)
    return -ENOMEM;
  p_mmap->req->tp_block_size = PAGE_SIZE;
  p_mmap->req->tp_frame_size = ADS_FRAME_BYTES;
  p_mmap->req->tp_block_nr = block_count;
  p_mmap->req->tp_frame_nr = block_count * (PAGE_SIZE / ADS_FRAME_BYTES);
  p_mmap->order = get_order(p_mmap->req->tp_block_size);
  ret = -ENOMEM;
  p_mmap->pg_vec = alloc_pg_vec(p_mmap->req, p_mmap->order);
  if (!p_mmap->pg_vec)
    goto free_req;

  p_mmap->rb = kzalloc(sizeof(*p_mmap->rb), GFP_KERNEL);
  if (!p_mmap->rb)
    goto free_pages;

  p_mmap->rb->pg_vec = p_mmap->pg_vec;
  p_mmap->rb->frame_max = (p_mmap->req->tp_frame_nr - 1);
  p_mmap->rb->head = 0;
  p_mmap->rb->frame_size = p_mmap->req->tp_frame_size;
  p_mmap->rb->pg_vec_order = p_mmap->order;
  p_mmap->rb->pg_vec_len = p_mmap->req->tp_block_nr;
  p_mmap->rb->pg_vec_pages = p_mmap->req->tp_block_size / PAGE_SIZE;
  p_mmap->rb->frames_per_block =
      p_mmap->req->tp_block_size / p_mmap->req->tp_frame_size;

  p_mmap->max_packets = p_mmap->req->tp_frame_nr;
  ((struct AdsRingControl *)p_mmap->pg_vec[0])->version = ADS_RING_VERSION;
  spin_lock_init(&p_mmap->writer_lock);
  mutex_init(&p_mmap->mapping_lock);
  atomic_set(&p_mmap->reader_open, 0);
  return 0;

free_pages:
  free_pg_vec(p_mmap->pg_vec, p_mmap->order, p_mmap->req->tp_block_nr);
free_req:
  kfree(p_mmap->req);
  return ret;
}

static int register_capture_device(struct pkt_mmap *ring)
{
  int ret = alloc_chrdev_region(&ring->mmap_dev, 0, 1, "ads_sniff_mmap");

  if (ret < 0)
    return ret;
  ring->mmap_cdev = cdev_alloc();
  if (!ring->mmap_cdev) {
    ret = -ENOMEM;
    goto unregister;
  }
  ring->mmap_cdev->ops = &mmap_fops_rx;
  ring->mmap_cdev->owner = THIS_MODULE;
  ret = cdev_add(ring->mmap_cdev, ring->mmap_dev, 1);
  if (ret < 0)
    goto put_device;
  return 0;

put_device:
  kobject_put(&ring->mmap_cdev->kobj);
  ring->mmap_cdev = NULL;
unregister:
  unregister_chrdev_region(ring->mmap_dev, 1);
  return ret;
}

static void mmap_clear_all(struct pkt_mmap *p_mmap)
{
  if (p_mmap->mmap_cdev) {
    cdev_del(p_mmap->mmap_cdev);
    unregister_chrdev_region(p_mmap->mmap_dev, 1);
  }
  free_pg_vec(p_mmap->pg_vec, p_mmap->order, p_mmap->req->tp_block_nr);
  kfree(p_mmap->rb);
  kfree(p_mmap->req);
  kfree(p_mmap);
}

#endif /* MMAP_UTILS_H_ */
