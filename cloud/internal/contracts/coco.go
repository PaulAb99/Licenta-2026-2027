package contracts

import "strings"

var CocoClasses = [80]string{
	"person", "bicycle", "car", "motorcycle", "airplane", "bus", "train", "truck", "boat",
	"traffic light", "fire hydrant", "stop sign", "parking meter", "bench", "bird", "cat", "dog",
	"horse", "sheep", "cow", "elephant", "bear", "zebra", "giraffe", "backpack", "umbrella",
	"handbag", "tie", "suitcase", "frisbee", "skis", "snowboard", "sports ball", "kite",
	"baseball bat", "baseball glove", "skateboard", "surfboard", "tennis racket", "bottle",
	"wine glass", "cup", "fork", "knife", "spoon", "bowl", "banana", "apple", "sandwich", "orange",
	"broccoli", "carrot", "hot dog", "pizza", "donut", "cake", "chair", "couch", "potted plant",
	"bed", "dining table", "toilet", "tv", "laptop", "mouse", "remote", "keyboard", "cell phone",
	"microwave", "oven", "toaster", "sink", "refrigerator", "book", "clock", "vase", "scissors",
	"teddy bear", "hair drier", "toothbrush",
}

var cocoClassSet = func() map[string]bool {
	m := make(map[string]bool, len(CocoClasses))
	for _, c := range CocoClasses {
		m[c] = true
	}
	return m
}()

// IsValidCocoClass returns true if class matches a known COCO-80 label (case-insensitive, trimmed).
func IsValidCocoClass(class string) bool {
	if class == "" || strings.TrimSpace(class) != class {
		return false
	}
	return cocoClassSet[strings.ToLower(class)]
}
